import json

import httpx
import pytest

from controlroom.models.base import ModelError
from controlroom.models.openai_compatible import OpenAICompatible, messages
from controlroom.state import Call, Observation, Run

ALERT = {"id": "A", "at": "", "type": "t", "severity": "low", "title": "T", "entities": {}}
TOOLS = [{"name": "get_user", "description": "d", "input_schema": {"type": "object"}}]


def model(handler):
    transport = httpx.MockTransport(handler)
    client = httpx.AsyncClient(transport=transport, base_url="http://model/v1")
    return OpenAICompatible("", "test", client=client, attempts=2)


def answer(arguments, calls=1):
    call = {"function": {"name": "get_user", "arguments": arguments}}
    message = {"content": "See who this is.", "tool_calls": [call] * calls}
    return {"choices": [{"message": message}], "usage": {"total_tokens": 321}}


async def test_a_call_is_read_from_the_answer():
    seen = []

    def handler(request):
        seen.append(json.loads(request.content))
        return httpx.Response(200, json=answer('{"user_id": "U001"}'))

    decision = await model(handler).decide(Run("R", alert=ALERT), TOOLS)
    assert decision.call == Call("get_user", {"user_id": "U001"})
    assert (decision.reason, decision.tokens) == ("See who this is.", 321)
    assert seen[0]["tools"][0]["function"]["name"] == "get_user"


@pytest.mark.parametrize("body", [answer("{broken"), answer("[1]"), answer("{}", calls=2)])
async def test_a_bad_answer_becomes_a_call_that_will_be_refused(body):
    decision = await model(lambda r: httpx.Response(200, json=body)).decide(
        Run("R", alert=ALERT), TOOLS
    )
    assert decision.call.tool == "(none)" or "not_valid_json" in decision.call.arguments


async def test_a_busy_server_is_tried_again_and_a_wrong_key_is_not():
    calls = []

    def busy_once(request):
        calls.append(1)
        return httpx.Response(503) if len(calls) == 1 else httpx.Response(200, json=answer("{}"))

    await model(busy_once).decide(Run("R", alert=ALERT), TOOLS)
    assert len(calls) == 2
    with pytest.raises(ModelError, match="401"):
        await model(lambda r: httpx.Response(401)).decide(Run("R", alert=ALERT), TOOLS)


def test_old_results_are_shortened():
    long = {"text": "x" * 5000}
    run = Run("R", alert=ALERT)
    run.observations = [Observation(n, Call("get_user", {}), long) for n in range(1, 11)]
    lengths = [len(m["content"]) for m in messages(run)[2:]]
    assert sum(n > 5000 for n in lengths) == 4 and max(lengths[:6]) < 600
