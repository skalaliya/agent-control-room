"""HTTP API and web page. It shows what the agents do and takes people's answers."""

import asyncio
import json
import os
import secrets
import uuid
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from controlroom.engine import Engine, NotAllowed, work
from controlroom.log import Conflict
from controlroom.state import Run

DEMO_USERS = {"Sara": "analyst", "Ben": "analyst", "Nadia": "lead"}
PAGE = Path(os.environ.get("CONTROLROOM_WEB", "web/dist"))


@dataclass(frozen=True)
class User:
    name: str
    role: str


class StartRun(BaseModel):
    alert_id: str = Field(max_length=20)


class Answer(BaseModel):
    approve: bool
    digest: str = Field(max_length=64)
    note: str = Field(default="", max_length=500)


def load_users() -> tuple[dict[str, User], bool]:
    """Tokens and roles. In a company this would be the single sign-on service.

    CONTROLROOM_USERS is JSON: {"<token>": {"name": "Sara", "role": "analyst"}}. Without it, the
    server makes up demo users with new tokens at each start.
    """
    configured = os.environ.get("CONTROLROOM_USERS")
    if configured:
        return {t: User(**u) for t, u in json.loads(configured).items()}, False
    return {secrets.token_urlsafe(24): User(n, r) for n, r in DEMO_USERS.items()}, True


def summary(run: Run) -> dict:
    pending = run.pending
    return {
        "id": run.id,
        "alert": run.alert,
        "status": run.status,
        "verdict": run.verdict,
        "summary": run.summary,
        "started_by": run.started_by,
        "model": run.model,
        "steps": run.steps,
        "tokens": run.tokens,
        "done": [{"tool": c.tool, "arguments": c.arguments} for c in run.done],
        "pending": pending
        and {
            "id": pending.id,
            "tool": pending.call.tool,
            "arguments": pending.call.arguments,
            "digest": pending.digest,
            "level": pending.level,
            "reason": pending.reason,
            "warnings": pending.warnings,
            "expires_at": pending.expires_at.isoformat(),
        },
    }


def create_app(engine: Engine, workers: int = 2) -> FastAPI:
    users, demo = load_users()

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        tasks = [
            asyncio.create_task(work(engine, f"worker-{uuid.uuid4().hex[:6]}"))
            for _ in range(workers)
        ]
        yield
        for task in tasks:
            task.cancel()

    app = FastAPI(title="Agent control room", lifespan=lifespan)

    def signed_in(authorization: Annotated[str, Header()] = "") -> User:
        token = authorization.removeprefix("Bearer ")
        for known, user in users.items():
            if secrets.compare_digest(known.encode(), token.encode()):
                return user
        raise HTTPException(401, "Sign in first.")

    Signed = Annotated[User, Depends(signed_in)]

    def find(run_id: str) -> Run:
        try:
            return engine.run(run_id)
        except KeyError:
            raise HTTPException(404, "There is no such case.") from None

    @app.get("/api/demo-users")
    def demo_users() -> list[dict]:
        if not demo:
            raise HTTPException(404)
        return [{"name": u.name, "role": u.role, "token": t} for t, u in users.items()]

    @app.get("/api/alerts")
    def alerts(_: Signed) -> list[dict]:
        return engine.estate.alerts()

    @app.get("/api/runs")
    def runs(_: Signed) -> list[dict]:
        return [summary(engine.run(r)) for r in engine.log.run_ids()[:100]]

    @app.post("/api/runs", status_code=201)
    def start(body: StartRun, user: Signed) -> dict:
        try:
            return summary(engine.run(engine.start(body.alert_id, user.name)))
        except KeyError:
            raise HTTPException(404, "There is no such alert.") from None

    @app.get("/api/runs/{run_id}")
    def one(run_id: str, _: Signed) -> dict:
        run = find(run_id)
        events = [e.public() for e in engine.log.events(run_id)]
        return summary(run) | {"events": events, "log_intact": engine.log.verify(run_id) is None}

    @app.post("/api/runs/{run_id}/approvals/{approval_id}")
    def answer(run_id: str, approval_id: str, body: Answer, user: Signed) -> dict:
        find(run_id)
        try:
            run = engine.decide(
                run_id, approval_id, body.digest, body.approve, user.name, user.role, body.note
            )
        except NotAllowed as error:
            raise HTTPException(403, str(error)) from None
        except Conflict as error:
            raise HTTPException(409, str(error)) from None
        except ValueError as error:
            raise HTTPException(422, str(error)) from None
        return summary(run)

    if PAGE.exists():
        app.mount("/", StaticFiles(directory=PAGE, html=True))
    return app
