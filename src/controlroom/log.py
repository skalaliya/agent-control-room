"""The event log. It is the only record of a run: its state, its history and its audit trail.

State is never stored next to the log, so the two cannot disagree. After a crash, a worker reads the
events and knows where to continue.

Each event is signed together with the signature of the one before it. Changing, removing or adding
an event breaks every signature after it, unless the writer also has the key. Cutting events off the
end leaves a valid shorter chain, so `heads` gives the latest signatures to store somewhere else.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from contextlib import closing
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    run_id TEXT, seq INTEGER, at TEXT, actor TEXT, kind TEXT, data TEXT, signature TEXT,
    PRIMARY KEY (run_id, seq));
CREATE TABLE IF NOT EXISTS leases (run_id TEXT PRIMARY KEY, worker TEXT, until TEXT);
"""


class Conflict(RuntimeError):
    """Somebody else added an event first. Read the run again and decide again."""


@dataclass(frozen=True)
class Event:
    run_id: str
    seq: int
    at: str
    actor: str
    kind: str
    data: dict
    signature: str = ""

    def public(self) -> dict:
        return asdict(self)


def now() -> datetime:
    return datetime.now(UTC)


class Log:
    def __init__(self, path: Path, key: bytes, clock=now) -> None:
        self.path, self.key, self.clock = path, key, clock
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as conn, conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path, timeout=10)

    def _sign(self, before: str, e: Event) -> str:
        text = json.dumps([before, e.run_id, e.seq, e.at, e.actor, e.kind, e.data], sort_keys=True)
        return hmac.new(self.key, text.encode(), hashlib.sha256).hexdigest()

    def append(self, run_id: str, seq: int, actor: str, kind: str, data: dict) -> Event:
        """Add event number `seq`. Fails when that number is taken, so two writers cannot both win."""
        at = self.clock().isoformat(timespec="milliseconds")
        with closing(self._connect()) as conn, conn:
            row = conn.execute(
                "SELECT seq, signature FROM events WHERE run_id = ? ORDER BY seq DESC LIMIT 1",
                (run_id,),
            ).fetchone()
            last, before = row or (0, "")
            if seq != last + 1:
                raise Conflict(f"{run_id} is at event {last}, not {seq - 1}")
            event = Event(run_id, seq, at, actor, kind, data)
            event = Event(run_id, seq, at, actor, kind, data, self._sign(before, event))
            try:
                conn.execute(
                    "INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (run_id, seq, at, actor, kind, json.dumps(data), event.signature),
                )
            except sqlite3.IntegrityError:
                raise Conflict(f"{run_id} already has event {seq}") from None
        return event

    def events(self, run_id: str) -> list[Event]:
        with closing(self._connect()) as conn:
            rows = conn.execute("SELECT * FROM events WHERE run_id = ? ORDER BY seq", (run_id,))
            return [Event(*r[:5], json.loads(r[5]), r[6]) for r in rows]

    def run_ids(self) -> list[str]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT run_id FROM events WHERE seq = 1 ORDER BY at DESC, rowid DESC"
            )
            return [r[0] for r in rows]

    def heads(self) -> dict[str, str]:
        return {r: self.events(r)[-1].signature for r in self.run_ids()}

    def verify(self, run_id: str) -> int | None:
        """The number of the first event that does not fit, or None when all is well."""
        before = ""
        for position, event in enumerate(self.events(run_id), start=1):
            expected = self._sign(before, event)
            if event.seq != position or not hmac.compare_digest(expected, event.signature):
                return event.seq
            before = event.signature
        return None

    def lease(self, run_id: str, worker: str, seconds: int = 60) -> bool:
        """Only one worker moves a run forward. A lease that ran out can be taken over."""
        at = self.clock()
        with closing(self._connect()) as conn, conn:
            taken = conn.execute(
                "INSERT INTO leases VALUES (:run, :worker, :until) ON CONFLICT (run_id) DO UPDATE "
                "SET worker = :worker, until = :until WHERE worker = :worker OR until < :now",
                {
                    "run": run_id,
                    "worker": worker,
                    "until": (at + timedelta(seconds=seconds)).isoformat(),
                    "now": at.isoformat(),
                },
            )
            return taken.rowcount == 1

    def release(self, run_id: str, worker: str) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute("DELETE FROM leases WHERE run_id = ? AND worker = ?", (run_id, worker))
