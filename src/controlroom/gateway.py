"""Everything between the model and the tools.

The model proposes a call. This module decides whether it is refused, carried out, or shown to a
person first. None of the rules are in a prompt, because a prompt can be talked round.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator
from mcp import Client

from controlroom.estate import Estate
from controlroom.state import Call, Run

POLICY = Path(__file__).with_name("policy.yml")
LEVELS = {"analyst": 1, "lead": 2}

CLOSE = {
    "name": "close_case",
    "description": (
        "Finish. Cite the step numbers that show why. Use `unsure` when the evidence is not enough, "
        "and a person will take over."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "verdict": {"enum": ["malicious", "harmless", "unsure"]},
            "summary": {"type": "string", "minLength": 10, "maxLength": 600},
            "evidence": {"type": "array", "items": {"type": "integer"}, "minItems": 1},
        },
        "required": ["verdict", "summary", "evidence"],
        "additionalProperties": False,
    },
}


class Refused(ValueError):
    """The model gets this text back and can try something else."""


@dataclass(frozen=True)
class NeedsApproval:
    level: str
    warnings: list[str]


def digest(call: Call) -> str:
    """A person approves exactly these arguments. Any change gives another digest."""
    text = json.dumps([call.tool, call.arguments], sort_keys=True)
    return hashlib.sha256(text.encode()).hexdigest()[:16]


class Gateway:
    def __init__(self, client: Client, estate: Estate, policy: Path = POLICY) -> None:
        self.client, self.estate = client, estate
        rules = yaml.safe_load(policy.read_text())
        self.limits, self.rules = rules["limits"], rules["tools"]
        self.schemas: dict[str, dict] = {}
        self.specs: list[dict] = []

    async def start(self) -> None:
        """Read the tools from the MCP server. Tools that the policy does not know stay hidden."""
        offered = {t.name: t for t in (await self.client.list_tools()).tools}
        missing = self.rules.keys() - offered.keys()
        if missing:
            raise RuntimeError(f"the policy names tools that do not exist: {sorted(missing)}")
        for name in self.rules:
            schema = json.loads(json.dumps(offered[name].input_schema))
            schema["properties"].pop("key", None)  # the gateway adds it, the model never sees it
            schema["required"] = [r for r in schema.get("required", []) if r != "key"]
            schema["additionalProperties"] = False
            self.schemas[name] = schema
            self.specs.append(
                {"name": name, "description": offered[name].description, "input_schema": schema}
            )
        self.specs.append(CLOSE)
        self.schemas["close_case"] = CLOSE["input_schema"]

    def _check_arguments(self, call: Call) -> None:
        if call.tool not in self.schemas:
            raise Refused(
                f"There is no tool called {call.tool}. Use one of {sorted(self.schemas)}."
            )
        errors = sorted(
            Draft202012Validator(self.schemas[call.tool]).iter_errors(call.arguments),
            key=lambda e: e.json_path,
        )
        if errors:
            raise Refused("; ".join(f"{e.json_path}: {e.message}" for e in errors[:3]))

    def check(self, run: Run, call: Call) -> NeedsApproval | None:
        """Refuse, ask for approval, or return None when the call may go ahead now."""
        self._check_arguments(call)
        rule = self.rules[call.tool]
        if rule["access"] == "read":
            return None

        ((kind, argument),) = rule["target"].items()
        target = call.arguments[argument]
        if target not in run.scope[kind]:
            raise Refused(f"{target} is not connected to this alert in the logs.")
        if target in rule.get("never", []):
            raise Refused(f"{call.tool} is never allowed on {target}.")
        if call in run.done:
            raise Refused("This has already been done.")
        if any(c == call for c, why in run.refusals if why.startswith("rejected")):
            raise Refused("A person has rejected this.")
        if sum(c.tool == call.tool for c in run.done) >= rule["most_per_run"]:
            raise Refused(f"{call.tool} has been used as often as one case allows.")
        if rule["approval"] == "none":
            return None

        special = self._special(kind, target) & set(rule.get("lead_when", []))
        warnings = [f"This is a {s}." if s != "vip" else "This is an executive." for s in special]
        if run.read_untrusted:
            warnings.append(
                "The agent read text written by an outsider before it asked for this. "
                "Check the reason against the logs."
            )
        return NeedsApproval("lead" if special else rule["approval"], sorted(warnings))

    def _special(self, kind: str, target: str) -> set[str]:
        if kind == "user":
            user = self.estate.one("users", target)
            found = {"vip"} if user["vip"] else set()
            return found | ({"service account"} if user["kind"] == "service" else set())
        if kind == "device":
            return {self.estate.one("devices", target)["kind"]}
        return set()

    def check_closing(self, run: Run, call: Call) -> None:
        self._check_arguments(call)
        known = {o.seq for o in run.observations}
        wrong = [n for n in call.arguments["evidence"] if n not in known]
        if wrong:
            raise Refused(
                f"Steps {wrong} are not results in this case. Use one of {sorted(known)}."
            )
        if call.arguments["verdict"] == "harmless":
            doubtful = [
                i["value"] for i in self.own_indicators(run) if i["reputation"] != "trusted"
            ]
            if doubtful:
                raise Refused(
                    f"Only a person can call this harmless: {doubtful[0]} is not trusted."
                )

    def own_indicators(self, run: Run) -> list[dict]:
        """The address, file or link in the alert itself, looked up without the model."""
        e = run.alert["entities"]
        values = [e[k] for k in ("ip", "hash") if k in e]
        if "email" in e:
            values.append(self.estate.one("emails", e["email"])["link_domain"])
        found = {
            r["value"]: r
            for v in values
            for r in self.estate.rows("SELECT * FROM indicators WHERE value = ?", v)
        }
        return [found.get(v, {"value": v, "reputation": "unknown"}) for v in values]

    async def carry_out(self, call: Call, key: str) -> dict:
        arguments = dict(call.arguments)
        if self.rules[call.tool]["access"] == "act":
            arguments["key"] = key
        result = await self.client.call_tool(call.tool, arguments, read_timeout_seconds=20)
        text = "".join(getattr(c, "text", "") for c in result.content)
        if result.is_error:
            return {"error": text[:500]}
        return result.structured_content or json.loads(text)
