import pytest
from conftest import Script

from controlroom.engine import NotAllowed
from controlroom.log import Conflict
from controlroom.state import CLOSED, ESCALATED, WAITING


async def until_waiting(engine, alert, user="sara"):
    run = await engine.advance(engine.start(alert, user))
    assert run.status == WAITING
    return run


def approve(engine, run, user="ben", role="analyst", digest=None, yes=True, note=""):
    a = run.pending
    return engine.decide(run.id, a.id, digest or a.digest, yes, user, role, note)


async def test_nothing_happens_before_a_person_agrees(engine, estate):
    async with engine.gateway.client:
        await engine.gateway.start()
        run = await until_waiting(engine, "A-101")
        assert estate.actions() == []
        approve(engine, run)
        await engine.advance(run.id)
        assert [a["tool"] for a in estate.actions()] == ["revoke_sessions"]


async def test_a_crash_at_any_point_gives_the_same_result(engine, estate, monkeypatch):
    """Stop after every single event, start again, and compare with an undisturbed run."""

    class Crash(RuntimeError):
        pass

    real, armed = engine.log.append, {"on": True}

    def append_then_crash(*args):
        event = real(*args)
        if armed["on"] and args[3] != "run_started":
            raise Crash
        return event

    monkeypatch.setattr(engine.log, "append", append_then_crash)
    async with engine.gateway.client:
        await engine.gateway.start()
        run_id, crashes = engine.start("A-101", "sara"), 0
        for _ in range(100):
            try:
                run = await engine.advance(run_id)
            except Crash:
                crashes += 1
                continue
            if not run.pending:
                break
            armed["on"] = False
            approve(engine, run)
            armed["on"] = True
        assert run.status == CLOSED and run.verdict == "malicious"
        assert crashes > 10
        assert [a["tool"] for a in estate.actions()] == ["revoke_sessions", "disable_account"]
        assert engine.log.verify(run_id) is None


async def test_an_action_without_a_recorded_result_is_not_done_twice(engine, estate, monkeypatch):
    async with engine.gateway.client:
        await engine.gateway.start()
        run = await until_waiting(engine, "A-101")
        approve(engine, run)
        real = engine.gateway.carry_out

        async def lost_answer(call, key):
            await real(call, key)
            raise ConnectionError("the answer got lost")

        monkeypatch.setattr(engine.gateway, "carry_out", lost_answer)
        with pytest.raises(ConnectionError):
            await engine.advance(run.id)
        monkeypatch.setattr(engine.gateway, "carry_out", real)
        await engine.advance(run.id)
        assert len(estate.actions()) == 1


async def test_who_may_approve(engine):
    async with engine.gateway.client:
        await engine.gateway.start()
        run = await until_waiting(engine, "A-303", user="nadia")  # a server
        assert run.pending.level == "lead"
        with pytest.raises(NotAllowed, match="security lead"):
            approve(engine, run)
        with pytest.raises(NotAllowed, match="you started"):
            approve(engine, run, "nadia", "lead")
        approve(engine, run, "omar", "lead")


async def test_an_approval_is_for_exactly_what_was_shown(engine):
    async with engine.gateway.client:
        await engine.gateway.start()
        run = await until_waiting(engine, "A-101")
        with pytest.raises(Conflict, match="not the one on your screen"):
            approve(engine, run, digest="0" * 16)
        approve(engine, run)
        with pytest.raises(Conflict, match="no longer open"):
            engine.decide(run.id, run.pending.id, run.pending.digest, True, "ben", "analyst")


async def test_silence_is_a_no(engine, clock, estate):
    async with engine.gateway.client:
        await engine.gateway.start()
        run = await until_waiting(engine, "A-301")
        clock.forward(minutes=241)
        with pytest.raises(Conflict, match="expired"):
            approve(engine, run)
        run = await engine.advance(run.id)
        assert run.status == CLOSED and "expired" in run.summary
        assert estate.actions() == []


async def test_a_rejection_needs_a_reason_and_ends_the_matter(engine, estate):
    async with engine.gateway.client:
        await engine.gateway.start()
        run = await until_waiting(engine, "A-301")
        with pytest.raises(ValueError, match="Say why"):
            approve(engine, run, yes=False)
        engine.model = Script(("isolate_device", {"device_id": "D002"}))
        approve(engine, run, yes=False, note="It is a test machine")
        run = await engine.advance(run.id)
        assert run.status == ESCALATED  # it kept asking, was refused, and lost the case
        assert "rejected" in run.refusals[1][1] and estate.actions() == []


@pytest.mark.parametrize(
    ("model", "reason"),
    [
        (Script(("search_playbooks", {"question": "vpn"})), "did not finish in 16 steps"),
        (Script(("search_playbooks", {"question": "vpn"}), tokens=25_000), "used 75000 tokens"),
        (Script(("(none)", {})), "4 calls that were refused"),
    ],
)
async def test_a_lost_agent_is_stopped(engine, model, reason):
    async with engine.gateway.client:
        await engine.gateway.start()
        engine.model = model
        run = await engine.advance(engine.start("A-101", "sara"))
        assert run.status == ESCALATED and reason in run.summary


async def test_evidence_must_exist(engine):
    async with engine.gateway.client:
        await engine.gateway.start()
        close = {"verdict": "malicious", "summary": "Trust me on this one.", "evidence": [99]}
        engine.model = Script(("close_case", close))
        run = await engine.advance(engine.start("A-101", "sara"))
        assert run.status == ESCALATED and "not results in this case" in run.refusals[0][1]
