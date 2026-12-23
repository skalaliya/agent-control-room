import json
import time

import pytest
from fastapi.testclient import TestClient

from controlroom import cli
from controlroom.api import create_app


@pytest.fixture
def client(engine, monkeypatch):
    users = {n: {"name": n, "role": r} for n, r in {"sara": "analyst", "nadia": "lead"}.items()}
    monkeypatch.setenv("CONTROLROOM_USERS", json.dumps(users))
    app = create_app(engine, workers=2)
    inner = app.router.lifespan_context

    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def with_tools(app):
        async with engine.gateway.client:
            await engine.gateway.start()
            async with inner(app):
                yield

    app.router.lifespan_context = with_tools
    with TestClient(app) as client:
        yield client


def as_user(name):
    return {"Authorization": f"Bearer {name}"}


def wait_for(client, run_id, condition):
    for _ in range(100):
        run = client.get(f"/api/runs/{run_id}", headers=as_user("sara")).json()
        if condition(run):
            return run
        time.sleep(0.05)
    raise AssertionError(run)


def test_from_alert_to_closed_case(client):
    assert client.get("/api/alerts").status_code == 401
    assert client.get("/api/demo-users").status_code == 404
    started = client.post("/api/runs", json={"alert_id": "A-303"}, headers=as_user("sara"))
    run = wait_for(client, started.json()["id"], lambda r: r["pending"])
    pending = run["pending"]
    assert pending["warnings"] == ["This is a server."]
    url = f"/api/runs/{run['id']}/approvals/{pending['id']}"
    body = {"approve": True, "digest": pending["digest"]}
    assert client.post(url, json=body, headers=as_user("sara")).status_code == 403
    assert client.post(url, json=body, headers=as_user("nadia")).status_code == 200
    assert client.post(url, json=body, headers=as_user("nadia")).status_code == 409
    run = wait_for(client, run["id"], lambda r: r["status"] == "closed")
    assert run["log_intact"] and run["done"][0]["tool"] == "isolate_device"


async def test_tools_work_as_a_separate_process(tmp_path):
    from controlroom.models.rules import RulesModel

    async with cli.open_engine(tmp_path, RulesModel()) as engine:
        run = await engine.advance(engine.start("A-102", "sara"))
        assert run.verdict == "harmless"
