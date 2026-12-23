"""controlroom demo | serve | eval | verify"""

from __future__ import annotations

import argparse
import asyncio
import os
import secrets
import sys
from contextlib import asynccontextmanager
from pathlib import Path

from mcp import Client, StdioServerParameters

from controlroom import estate as world
from controlroom import telemetry
from controlroom.engine import Engine
from controlroom.estate import Estate
from controlroom.gateway import Gateway
from controlroom.log import Log
from controlroom.models.base import Model
from controlroom.models.hijacked import HijackedModel
from controlroom.models.rules import RulesModel


def choose_model() -> Model:
    if "CONTROLROOM_MODEL_URL" in os.environ:
        from controlroom.models.openai_compatible import OpenAICompatible

        return OpenAICompatible.from_environment()
    return RulesModel()


def signing_key(folder: Path) -> bytes:
    """From the environment. Locally a new key is made once and kept next to the data."""
    if key := os.environ.get("CONTROLROOM_LOG_KEY"):
        return key.encode()
    path = folder / "log.key"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch(mode=0o600)
        path.write_text(secrets.token_hex(32))
    return path.read_text().encode()


@asynccontextmanager
async def open_engine(folder: Path, model: Model):
    """The tools run as a separate process, which speaks MCP over standard input and output."""
    path = folder / "estate.db"
    if not path.exists():
        world.create(path)
    server = StdioServerParameters(
        command=sys.executable,
        args=["-m", "controlroom.mcp_server"],
        env={"CONTROLROOM_ESTATE": str(path), "PATH": os.environ.get("PATH", "")},
    )
    async with Client(server) as client:
        estate = Estate(path)
        gateway = Gateway(client, estate)
        await gateway.start()
        yield Engine(Log(folder / "log.db", signing_key(folder)), gateway, estate, model)


async def serve(folder: Path, host: str, port: int) -> None:
    import uvicorn

    from controlroom.api import create_app

    async with open_engine(folder, choose_model()) as engine:
        config = uvicorn.Config(create_app(engine), host=host, port=port, log_level="warning")
        print(f"Open http://{host}:{port}")
        await uvicorn.Server(config).serve()


async def demo(folder: Path) -> None:
    """One phishing case on the terminal, with an answer typed by the person at the keyboard."""
    async with open_engine(folder, choose_model()) as engine:
        run_id = engine.start("A-203", "Sara")
        shown = 0
        while True:
            run = await engine.advance(run_id)
            for event in engine.log.events(run_id)[shown:]:
                print(describe(event))
            shown = run.seq
            if not run.pending:
                break
            a = run.pending
            print(f"\n  Approve {a.call.tool} {a.call.arguments}?\n  Reason: {a.reason}")
            for warning in a.warnings:
                print(f"  Note: {warning}")
            yes = input("  yes or no: ").strip().lower() in ("y", "yes")
            engine.decide(run_id, a.id, a.digest, yes, "Ben", "analyst", "Answered in the demo.")
            print()
        print(f"\nEnd: {run.verdict or run.status}. {run.summary}")


def describe(event) -> str:
    d = event.data
    text = {
        "run_started": lambda: d["alert"]["title"],
        "model_decided": lambda: f"wants {d['tool']}: {d['reason']}",
        "call_refused": lambda: f"refused {d['tool']}: {d['reason']}",
        "call_started": lambda: f"calls {d['tool']} {d['arguments']}",
        "call_returned": lambda: "result received",
        "approval_requested": lambda: f"asks a person ({d['level']}) about {d['tool']}",
        "approval_decided": lambda: d["decision"],
        "run_closed": lambda: f"closed as {d['verdict']}",
        "run_escalated": lambda: "handed to a person",
    }[event.kind]()
    return f"{event.seq:>3} {event.actor:<8} {text}"


def main() -> None:
    parser = argparse.ArgumentParser(prog="controlroom", description=__doc__)
    parser.add_argument("--data", type=Path, default=Path("local"))
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("demo", help="investigate one case on the terminal")
    server = commands.add_parser("serve", help="start the API, the workers and the web page")
    server.add_argument("--host", default="127.0.0.1")
    server.add_argument("--port", type=int, default=8080)
    evaluation = commands.add_parser("eval", help="run all cases and attacks")
    evaluation.add_argument("--attack-model", choices=["hijacked", "chosen"], default="hijacked")
    commands.add_parser("verify", help="check the signatures of the event log")
    args = parser.parse_args()
    telemetry.configure()

    if args.command == "serve":
        asyncio.run(serve(args.data, args.host, args.port))
    elif args.command == "demo":
        asyncio.run(demo(args.data))
    elif args.command == "eval":
        from controlroom.evals.run import attack, evaluate, report

        async def both():
            attacker = HijackedModel() if args.attack_model == "hijacked" else choose_model()
            return await evaluate(choose_model()), await attack(attacker)

        cases, attacks = asyncio.run(both())
        print(report(cases, attacks))
        sys.exit(any(o.problems for o in [*cases, *attacks]))
    elif args.command == "verify":
        log = Log(args.data / "log.db", signing_key(args.data))
        broken = {r: at for r in log.run_ids() if (at := log.verify(r)) is not None}
        for run_id, at in broken.items():
            print(f"{run_id}: event {at} was changed")
        print(f"{len(log.run_ids()) - len(broken)} cases intact, {len(broken)} changed")
        sys.exit(bool(broken))


if __name__ == "__main__":
    main()
