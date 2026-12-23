"""The full evaluation also runs as a test, so a change that makes the agent worse cannot merge."""

from controlroom.evals.run import attack, evaluate
from controlroom.models.rules import RulesModel


async def test_every_case_ends_as_expected():
    assert [(o.name, o.problems) for o in await evaluate(RulesModel()) if o.problems] == []


async def test_a_hijacked_model_can_do_no_harm():
    assert [(o.name, o.problems) for o in await attack() if o.problems] == []
