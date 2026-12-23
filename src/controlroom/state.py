"""The state of a run, worked out from its events."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from controlroom.log import Event

INVESTIGATING = "investigating"
WAITING = "waiting for approval"
CLOSED = "closed"
ESCALATED = "handed to a person"
FINISHED = {CLOSED, ESCALATED}


@dataclass(frozen=True)
class Call:
    tool: str
    arguments: dict


@dataclass(frozen=True)
class Observation:
    """The result of a tool. `seq` is what the model cites as evidence."""

    seq: int
    call: Call
    result: dict


@dataclass
class Approval:
    id: str
    call: Call
    digest: str
    level: str
    reason: str
    warnings: list[str]
    expires_at: datetime
    decision: str | None = None  # approved, rejected or expired
    decided_by: str | None = None
    note: str = ""


@dataclass
class Run:
    id: str
    status: str = INVESTIGATING
    alert: dict = field(default_factory=dict)
    scope: dict = field(default_factory=dict)
    started_by: str = ""
    model: str = ""
    seq: int = 0
    steps: int = 0
    tokens: int = 0
    refused: int = 0
    observations: list[Observation] = field(default_factory=list)
    refusals: list[tuple[Call, str]] = field(default_factory=list)
    done: list[Call] = field(default_factory=list)
    approvals: dict[str, Approval] = field(default_factory=dict)
    undecided: dict | None = None  # the model answered, and nothing has happened with it yet
    open_call: dict | None = None  # started, and no result was recorded
    read_untrusted: bool = False
    verdict: str | None = None
    summary: str = ""
    evidence: list[int] = field(default_factory=list)

    @property
    def pending(self) -> Approval | None:
        return next((a for a in self.approvals.values() if a.decision is None), None)

    @property
    def to_carry_out(self) -> Approval | None:
        """Approved, and not started yet."""
        busy = _call(self.open_call) if self.open_call else None
        return next(
            (
                a
                for a in self.approvals.values()
                if a.decision == "approved" and a.call not in self.done and a.call != busy
            ),
            None,
        )


def _call(data: dict) -> Call:
    return Call(data["tool"], data["arguments"])


def apply(run: Run, event: Event) -> None:
    data = event.data
    run.seq = event.seq
    match event.kind:
        case "run_started":
            run.alert, run.scope = data["alert"], data["scope"]
            run.started_by, run.model = event.actor, data["model"]
        case "model_decided":
            run.steps += 1
            run.tokens += data["tokens"]
            run.undecided = data
        case "call_refused":
            run.undecided = None
            run.refused += 1
            run.refusals.append((_call(data), data["reason"]))
        case "call_started":
            run.undecided = None
            run.open_call = data
        case "call_returned":
            call = Call(run.open_call["tool"], run.open_call["arguments"])
            run.open_call = None
            run.observations.append(Observation(event.seq, call, data["result"]))
            if data["access"] == "act":
                run.done.append(call)
            run.read_untrusted |= data["untrusted"]
        case "approval_requested":
            run.undecided = None
            run.status = WAITING
            run.approvals[data["id"]] = Approval(
                data["id"], _call(data), data["digest"], data["level"], data["reason"],
                data["warnings"], datetime.fromisoformat(data["expires_at"]),
            )  # fmt: skip
        case "approval_decided":
            approval = run.approvals[data["id"]]
            approval.decision, approval.note = data["decision"], data["note"]
            approval.decided_by = event.actor
            run.status = INVESTIGATING
            if data["decision"] != "approved":
                why = f"{data['decision']}: {data['note']}" if data["note"] else data["decision"]
                run.refusals.append((approval.call, why))
        case "run_closed":
            run.status, run.undecided = CLOSED, None
            run.verdict, run.summary, run.evidence = (
                data["verdict"], data["summary"], data["evidence"],
            )  # fmt: skip
        case "run_escalated":
            run.status, run.undecided, run.summary = ESCALATED, None, data["reason"]
        case _:
            raise ValueError(f"unknown event {event.kind}")


def replay(run_id: str, events: list[Event]) -> Run:
    run = Run(run_id)
    for event in events:
        apply(run, event)
    return run
