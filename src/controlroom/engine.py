"""Moves a run forward, one recorded step at a time.

A step is written down before and after it happens. If the process stops in between, the next worker
finds a call without a result and makes it again. Reading twice is harmless. An action has a key that
is fixed by its place in the log, so the second attempt does nothing.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import timedelta

from opentelemetry import trace

from controlroom.estate import Estate
from controlroom.gateway import LEVELS, Gateway, NeedsApproval, Refused, digest
from controlroom.log import Conflict, Event, Log
from controlroom.models.base import Model, ModelError
from controlroom.state import FINISHED, WAITING, Call, Run, replay

tracer = trace.get_tracer("controlroom")


class NotAllowed(PermissionError):
    pass


class Engine:
    def __init__(self, log: Log, gateway: Gateway, estate: Estate, model: Model) -> None:
        self.log, self.gateway, self.estate, self.model = log, gateway, estate, model

    def run(self, run_id: str) -> Run:
        events = self.log.events(run_id)
        if not events:
            raise KeyError(run_id)
        return replay(run_id, events)

    def _add(self, run: Run, actor: str, kind: str, **data) -> Event:
        return self.log.append(run.id, run.seq + 1, actor, kind, data)

    def start(self, alert_id: str, user: str) -> str:
        alert = self.estate.alert(alert_id)
        run_id = f"R-{uuid.uuid4().hex[:10]}"
        scope = {k: sorted(v) for k, v in self.estate.in_scope(alert).items()}
        self.log.append(
            run_id,
            1,
            user,
            "run_started",
            {"alert": alert, "scope": scope, "model": self.model.name},
        )
        return run_id

    async def advance(self, run_id: str) -> Run:
        """Work until the run is finished or waits for a person."""
        while True:
            run = self.run(run_id)
            if run.status in FINISHED or not await self._step(run):
                return self.run(run_id)

    async def _step(self, run: Run) -> bool:
        """One step. False means that there is nothing to do until a person decides."""
        if run.open_call:
            await self._finish_call(run)
        elif run.pending:
            if self.log.clock() < run.pending.expires_at:
                return False
            self._add(run, "system", "approval_decided", id=run.pending.id, decision="expired",
                      note="nobody answered in time")  # fmt: skip
        elif approval := run.to_carry_out:
            self._begin_call(run, approval.call)
        elif run.undecided:
            self._handle(run, Call(run.undecided["tool"], run.undecided["arguments"]))
        elif reason := self._out_of_budget(run):
            self._add(run, "system", "run_escalated", reason=reason)
        else:
            await self._ask_model(run)
        return True

    def _out_of_budget(self, run: Run) -> str | None:
        limits = self.gateway.limits
        if run.refused >= limits["refused_calls"]:
            return f"The agent made {run.refused} calls that were refused."
        if run.steps >= limits["steps"]:
            return f"The agent did not finish in {run.steps} steps."
        if run.tokens >= limits["tokens"]:
            return f"The agent used {run.tokens} tokens."
        return None

    async def _ask_model(self, run: Run) -> None:
        with tracer.start_as_current_span(f"chat {self.model.name}") as span:
            span.set_attribute("gen_ai.operation.name", "chat")
            span.set_attribute("gen_ai.request.model", self.model.name)
            span.set_attribute("controlroom.run_id", run.id)
            try:
                decision = await self.model.decide(run, self.gateway.specs)
            except ModelError as error:
                span.record_exception(error)
                self._add(run, "system", "run_escalated", reason=f"The model failed: {error}")
                return
            span.set_attribute("gen_ai.usage.total_tokens", decision.tokens)
        self._add(
            run, "agent", "model_decided", tool=decision.call.tool,
            arguments=decision.call.arguments, reason=decision.reason, tokens=decision.tokens,
        )  # fmt: skip

    def _handle(self, run: Run, call: Call) -> None:
        try:
            if call.tool == "close_case":
                self.gateway.check_closing(run, call)
                if call.arguments["verdict"] == "unsure":
                    self._add(run, "agent", "run_escalated", reason=call.arguments["summary"])
                else:
                    self._add(run, "agent", "run_closed", **call.arguments)
                return
            needed = self.gateway.check(run, call)
        except Refused as error:
            self._add(run, "gateway", "call_refused", tool=call.tool, arguments=call.arguments,
                      reason=str(error))  # fmt: skip
            return
        if needed:
            self._request_approval(run, call, needed)
        else:
            self._begin_call(run, call)

    def _request_approval(self, run: Run, call: Call, needed: NeedsApproval) -> None:
        expires = self.log.clock() + timedelta(minutes=self.gateway.limits["approval_minutes"])
        self._add(
            run, "gateway", "approval_requested", id=f"{run.id}-{run.seq + 1}", tool=call.tool,
            arguments=call.arguments, digest=digest(call), level=needed.level,
            reason=run.undecided["reason"], warnings=needed.warnings, expires_at=expires.isoformat(),
        )  # fmt: skip

    def _begin_call(self, run: Run, call: Call) -> None:
        # The key comes from the position in the log, so it is the same after a restart.
        key = f"{run.id}-{run.seq + 1}"
        self._add(run, "gateway", "call_started", tool=call.tool, arguments=call.arguments, key=key)

    async def _finish_call(self, run: Run) -> None:
        call = Call(run.open_call["tool"], run.open_call["arguments"])
        rule = self.gateway.rules[call.tool]
        with tracer.start_as_current_span(f"execute_tool {call.tool}") as span:
            span.set_attribute("gen_ai.operation.name", "execute_tool")
            span.set_attribute("gen_ai.tool.name", call.tool)
            span.set_attribute("controlroom.run_id", run.id)
            result = await self.gateway.carry_out(call, run.open_call["key"])
        self._add(run, "tool", "call_returned", result=result, access=rule["access"],
                  untrusted=rule.get("untrusted", False))  # fmt: skip

    def decide(self, run_id: str, approval_id: str, seen_digest: str, approve: bool,
               user: str, role: str, note: str = "") -> Run:  # fmt: skip
        """A person's answer. `seen_digest` is what was on their screen."""
        run = self.run(run_id)
        approval = run.approvals.get(approval_id)
        if approval is None or run.status != WAITING or approval.decision:
            raise Conflict("This request is no longer open.")
        if self.log.clock() >= approval.expires_at:
            raise Conflict("This request has expired.")
        if seen_digest != approval.digest:
            raise Conflict("The request is not the one on your screen. Load the page again.")
        if LEVELS.get(role, 0) < LEVELS[approval.level]:
            raise NotAllowed("A security lead has to decide this.")
        if approve and approval.level == "lead" and user == run.started_by:
            raise NotAllowed("Somebody else has to approve this, because you started the case.")
        if not approve and not note.strip():
            raise ValueError("Say why, so that the agent can take it into account.")
        self._add(run, user, "approval_decided", id=approval_id,
                  decision="approved" if approve else "rejected", note=note.strip())  # fmt: skip
        return self.run(run_id)


async def work(engine: Engine, worker: str, pause: float = 0.5) -> None:
    """Pick up every run that can move. Several workers can do this at the same time."""
    while True:
        for run_id in engine.log.run_ids():
            run = engine.run(run_id)
            if run.status in FINISHED or not engine.log.lease(run_id, worker):
                continue
            try:
                await engine.advance(run_id)
            except Conflict:
                pass  # a person answered at the same moment, so look again next time
            finally:
                engine.log.release(run_id, worker)
        await asyncio.sleep(pause)
