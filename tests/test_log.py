import json
import sqlite3

import pytest

from controlroom.log import Conflict, Log


@pytest.fixture
def log(tmp_path, clock):
    log = Log(tmp_path / "log.db", b"key", clock)
    for n in range(1, 5):
        log.append("R-1", n, "agent", "note", {"n": n})
    return log


def change(log, sql, *params):
    with sqlite3.connect(log.path) as conn:
        conn.execute(sql, params)


def test_untouched_log_is_intact(log):
    assert log.verify("R-1") is None


def test_changes_are_found(log):
    change(log, "UPDATE events SET data = ? WHERE seq = 2", json.dumps({"n": 9}))
    assert log.verify("R-1") == 2


def test_removed_event_is_found(log):
    change(log, "DELETE FROM events WHERE seq = 2")
    assert log.verify("R-1") == 3


def test_cutting_the_end_changes_the_head(log):
    saved = log.heads()
    change(log, "DELETE FROM events WHERE seq = 4")
    assert log.verify("R-1") is None  # the signatures alone cannot see this
    assert log.heads() != saved


def test_two_writers_cannot_both_win(log):
    log.append("R-1", 5, "ben", "note", {})
    with pytest.raises(Conflict):
        log.append("R-1", 5, "nadia", "note", {})


def test_a_dead_worker_loses_its_lease(log, clock):
    assert log.lease("R-1", "one") and log.lease("R-1", "one")
    assert not log.lease("R-1", "two")
    clock.forward(seconds=61)
    assert log.lease("R-1", "two")
