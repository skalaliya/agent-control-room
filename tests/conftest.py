from datetime import UTC, datetime, timedelta

import pytest
from mcp import Client

from controlroom import estate as world
from controlroom.engine import Engine
from controlroom.estate import Estate
from controlroom.gateway import Gateway
from controlroom.log import Log
from controlroom.mcp_server import build
from controlroom.models.base import Decision
from controlroom.models.rules import RulesModel
from controlroom.state import Call


class Clock:
    def __init__(self):
        self.time = datetime(2026, 8, 14, 9, tzinfo=UTC)

    def __call__(self):
        return self.time

    def forward(self, **amount):
        self.time += timedelta(**amount)


class Script:
    """A model that proposes the given calls, one after the other."""

    name = "script"

    def __init__(self, *calls, tokens=0):
        self.calls, self.tokens = list(calls), tokens

    async def decide(self, run, tools):
        tool, arguments = self.calls[min(run.steps, len(self.calls) - 1)]
        return Decision(Call(tool, arguments), "because", self.tokens)


@pytest.fixture
def estate(tmp_path):
    world.create(tmp_path / "estate.db")
    return Estate(tmp_path / "estate.db")


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
async def gateway(estate):
    # Opened and closed by hand in the tests' own task, see `connected`.
    return Gateway(Client(build(estate)), estate)


@pytest.fixture
def engine(gateway, estate, tmp_path, clock):
    return Engine(Log(tmp_path / "log.db", b"key", clock), gateway, estate, RulesModel())
