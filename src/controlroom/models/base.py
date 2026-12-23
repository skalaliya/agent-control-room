from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from controlroom.state import Call, Run


class ModelError(RuntimeError):
    pass


@dataclass(frozen=True)
class Decision:
    call: Call
    reason: str
    tokens: int = 0


class Model(Protocol):
    """Looks at the run so far and proposes one call. It cannot make the call itself."""

    name: str

    async def decide(self, run: Run, tools: list[dict]) -> Decision: ...
