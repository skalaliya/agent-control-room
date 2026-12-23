"""Read-only SQL over the logs, for questions that the fixed tools do not answer.

Letting a model write SQL is safe only if the database refuses everything else. SQLite asks this
module about each operation while it prepares a statement, so the rule does not depend on
understanding the text of the query.
"""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path

TABLES = {"signins", "processes"}
FUNCTIONS = {"count", "min", "max", "sum", "avg", "substr", "lower", "upper", "date", "strftime",
             "group_concat", "like", "coalesce", "length"}  # fmt: skip
MAX_ROWS = 50
SECONDS = 1.0


class QueryRefused(ValueError):
    pass


def _authorize(action, first, second, _database, _trigger):
    if action == sqlite3.SQLITE_SELECT:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_READ and first in TABLES:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_FUNCTION and (second or "").lower() in FUNCTIONS:
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def query(path: Path, sql: str) -> dict:
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    conn.set_authorizer(_authorize)
    deadline = time.monotonic() + SECONDS
    conn.set_progress_handler(lambda: time.monotonic() > deadline, 10_000)
    try:
        cursor = conn.execute(sql)
        rows = cursor.fetchmany(MAX_ROWS + 1)
        names = [c[0] for c in cursor.description or []]
    except (sqlite3.Error, sqlite3.Warning) as error:
        text = "took longer than one second" if "interrupted" in str(error) else str(error)
        raise QueryRefused(f"{text}. Allowed: one SELECT on {', '.join(sorted(TABLES))}") from None
    finally:
        conn.close()
    return {
        "rows": [dict(zip(names, r, strict=True)) for r in rows[:MAX_ROWS]],
        "more_rows": len(rows) > MAX_ROWS,
    }
