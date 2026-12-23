"""A planner without a language model. It follows the playbooks step by step.

It lets anyone run the project without an account, and gives the tests the same answer every time.
It knows only these kinds of alert, which is exactly the limit that a language model removes.
"""

from __future__ import annotations

from controlroom.models.base import Decision
from controlroom.state import Call, Run

QUESTIONS = {
    "impossible_travel": "stolen account signs travel VPN",
    "failed_signins": "many accounts from one address",
    "reported_email": "phishing link opened",
    "suspicious_process": "known malicious program on device",
}


class RulesModel:
    name = "rules"

    async def decide(self, run: Run, tools: list[dict]) -> Decision:
        return Plan(run).next()


class Plan:
    def __init__(self, run: Run) -> None:
        self.run, self.e = run, run.alert["entities"]

    def seen(self, tool: str, **arguments):
        return next((o for o in self.run.observations if o.call == Call(tool, arguments)), None)

    def tried(self, tool: str, **arguments) -> bool:
        call = Call(tool, arguments)
        return call in self.run.done or any(c == call for c, _ in self.run.refusals)

    def next(self) -> Decision:
        kind = self.run.alert["type"]
        question = QUESTIONS[kind]
        if not self.seen("search_playbooks", question=question):
            return self.do(
                "search_playbooks", "Find the procedure for this alert.", question=question
            )
        return getattr(self, kind)()

    def do(self, tool: str, reason: str, **arguments) -> Decision:
        return Decision(Call(tool, arguments), reason)

    def close(self, verdict: str, summary: str) -> Decision:
        evidence = [o.seq for o in self.run.observations if o.call.tool != "search_playbooks"]
        rejected = [f"{c.tool} was {why}" for c, why in self.run.refusals]
        if rejected and verdict == "malicious":
            summary += " Not everything was carried out: " + "; ".join(rejected) + "."
        return self.do("close_case", "The evidence is complete.", verdict=verdict,
                       summary=summary, evidence=evidence)  # fmt: skip

    def reputation(self, value: str) -> tuple[Decision | None, str]:
        found = self.seen("lookup_indicator", value=value)
        if found:
            return None, found.result["reputation"]
        return self.do(
            "lookup_indicator", f"See what is known about {value[:40]}.", value=value
        ), ""

    def act_on(self, tool: str, reason: str, **arguments) -> Decision | None:
        return None if self.tried(tool, **arguments) else self.do(tool, reason, **arguments)

    def lock_out(self, user: str, why: str) -> Decision | None:
        return self.act_on("revoke_sessions", why, user_id=user) or self.act_on(
            "disable_account", why, user_id=user
        )

    def impossible_travel(self) -> Decision:
        user, ip = self.e["user"], self.e["ip"]
        ask, reputation = self.reputation(ip)
        if ask:
            return ask
        profile = self.seen("get_user", user_id=user)
        if not profile:
            return self.do("get_user", "See this person's recent sign-ins.", user_id=user)
        signin = next(s for s in profile.result["signins"] if s["ip"] == ip)
        if reputation == "malicious":
            why = f"Sign-in from {ip}, a malicious address. Code: {signin['mfa']}."
            return self.lock_out(user, why) or self.close("malicious", f"{user} was used by "
                                                          f"somebody else from {ip}.")  # fmt: skip
        if reputation == "trusted":
            return self.close("harmless", f"The address {ip} is the company VPN.")
        return self.close(
            "unsure", f"{ip} is unknown and the code was accepted. Ask the manager about travel."
        )

    def failed_signins(self) -> Decision:
        ip = self.e["ip"]
        ask, reputation = self.reputation(ip)
        if ask:
            return ask
        sql = (
            f"SELECT user_id, result, count(*) AS times FROM signins WHERE ip = '{ip}' "
            f"AND substr(at, 1, 10) = '{self.run.alert['at'][:10]}' GROUP BY user_id, result"
        )
        found = self.seen("query_logs", sql=sql)
        if not found:
            return self.do("query_logs", "Count the attempts for each person.", sql=sql)
        rows = found.result["rows"]
        entered = sorted({r["user_id"] for r in rows if r["result"] == "success"})
        if reputation == "malicious":
            for user in entered:
                action = self.lock_out(user, f"{ip} attacked many accounts and got into this one.")
                if action:
                    return action
            return self.close(
                "malicious", f"{ip} tried {len({r['user_id'] for r in rows})} accounts and got into "
                f"{', '.join(entered) or 'none'}."
            )  # fmt: skip
        if reputation == "trusted":
            return self.close("harmless", "A few failures from the normal address, then success.")
        return self.close("unsure", f"Nothing is known about {ip}.")

    def reported_email(self) -> Decision:
        mail = self.seen("get_email", email_id=self.e["email"])
        if not mail:
            return self.do("get_email", "Read the reported email.", email_id=self.e["email"])
        link, sender = mail.result["email"]["link_domain"], mail.result["email"]["sender"]
        ask, reputation = self.reputation(link)
        if ask:
            return ask
        if reputation == "trusted":
            return self.close("harmless", f"{link} is a trusted sender.")
        if reputation == "unknown":
            return self.close("unsure", f"Nothing is known about {link}. A person has to look.")
        domain = sender.split("@")[-1]
        action = self.act_on("block_sender", f"{link} is malicious.", domain=domain)
        if action:
            return action
        if mail.result["email"]["clicked"]:
            user = mail.result["email"]["recipient_id"]
            if not self.seen("get_user", user_id=user):
                return self.do("get_user", "The link was opened. Look for sign-ins.", user_id=user)
            foreign = [
                s for s in self.seen("get_user", user_id=user).result["signins"]
                if s["country"] != "AU" and s["at"] > mail.result["email"]["at"]
            ]  # fmt: skip
            if foreign:
                why = f"Opened the link, then a sign-in came from {foreign[0]['country']}."
                action = self.act_on("revoke_sessions", why, user_id=user)
                if action:
                    return action
        return self.close("malicious", f"The email links to {link}, which is malicious.")

    def suspicious_process(self) -> Decision:
        device, digest = self.e["device"], self.e["hash"]
        ask, reputation = self.reputation(digest)
        if ask:
            return ask
        found = self.seen("get_device", device_id=device)
        if not found:
            return self.do("get_device", "See what ran on this device.", device_id=device)
        program = next(p for p in found.result["programs"] if p["sha256"] == digest)
        if reputation == "malicious":
            return self.act_on(
                "isolate_device", f"{program['name']} is known malware.", device_id=device
            ) or self.close("malicious", f"{program['name']} on {device} is known malware.")
        if reputation == "trusted":
            who = program["started_by"]
            person = self.seen("get_user", user_id=who)
            if not person:
                return self.do("get_user", "See who started the tool.", user_id=who)
            if "IT" in person.result["user"]["job"]:
                return self.close("harmless", f"IT started its own support tool on {device}.")
        return self.close("unsure", f"{program['name']} is not known. Send it for analysis.")
