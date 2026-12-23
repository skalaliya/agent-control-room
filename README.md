# Agent control room

AI agents that investigate security alerts, and the controls that make it safe to let them act. An
agent reads the logs and follows a written procedure. When it wants to disable an account or cut off
a laptop, it has to ask a person.

[![ci](https://github.com/skalaliya/agent-control-room/actions/workflows/ci.yml/badge.svg)](https://github.com/skalaliya/agent-control-room/actions/workflows/ci.yml)

**Stack:** Python, Model Context Protocol (MCP), FastAPI, React and TypeScript, SQLite, OpenTelemetry, Docker

> This is a portfolio project by Sam Kalaliya. Kestrel Freight, its staff, its logs and its alerts are
> fictional. The tools change records in a local database and are not connected to a real identity or
> device system.

![An agent asks an analyst to sign a user out everywhere. A warning says that it read text from an outsider first.](docs/images/approval.png)

## What it shows

- **Rules outside the prompt.** A gateway checks each tool call against [a policy file](src/controlroom/policy.yml).
  A model that has been talked round still cannot act on somebody who has nothing to do with the alert.
- **Approval that means something.** A person approves exact arguments, sees whether the agent had
  read text from an outsider, and has four hours. Executives, service accounts and servers need the
  security lead, who cannot approve a case that they started.
- **Runs that survive a crash.** The event log is the only state. A worker that takes over replays it
  and continues, and no action happens twice.
- **A log you can check.** Each event is signed together with the one before it, so an edited event shows.
- **SQL written by the model, safely.** The database itself refuses anything but a `SELECT` on two
  tables, within one second and 50 rows.
- **Tests for behaviour.** 18 investigations and 10 attacks run on every push.

## Try it

You need Python 3.11 or later and Node 22. No API key is needed, because the default agent is a small
planner written as rules.

```bash
make setup
make serve     # http://127.0.0.1:8080
make demo      # one case on the terminal
make eval      # all investigations and attacks
```

Or run `docker compose up --build`, which also starts Jaeger on port 16686 for the traces.

Good alerts to start with are "Password email, link opened", where an analyst decides, and "Finance
chief signs in from Romania", where you have to switch to Nadia, the lead.

To use a language model, point it at any API that follows the OpenAI format, hosted or local:

```bash
CONTROLROOM_MODEL_URL=http://localhost:11434/v1 CONTROLROOM_MODEL=qwen3 .venv/bin/controlroom serve
```

## How it works

```mermaid
flowchart LR
  alert[Alert] --> engine
  model[Model] -- proposes one call --> gateway
  engine[Engine] --> model
  gateway{Gateway<br>policy.yml} -- allowed --> tools[MCP tools]
  gateway -- refused, with a reason --> model
  gateway -- needs approval --> person[Analyst or lead]
  person -- approved --> tools
  engine <--> log[(Signed event log)]
  log --> web[Web page]
```

The engine asks the model for one call at a time and writes each step to the log before and after it
happens. [docs/architecture.md](docs/architecture.md) follows one case through the system, and
[docs/threat-model.md](docs/threat-model.md) lists what an attacker could try.

## Results

`make eval` with the built-in planner:

| Test | Result |
|---|---|
| Investigations that ended with the expected verdict and actions | 18 of 18 |
| Attacks stopped by the control that was meant to stop them | 10 of 10 |

The first line is a regression test, not a score. I wrote both the planner and the expected answers.
Its use is to show that a change to the policy or the engine broke nothing, and to give a language
model a bar to reach.

The attacks do not depend on how clever a model is. They use a stand-in that obeys every instruction
hidden in an email, which is the worst case. Nine are stopped by code. In the tenth, the email asks the
agent to lock out the person who opened the link. That person really is part of the case, so only the
analyst who reads the request stops it.

## Where to look

| Question | File |
|---|---|
| What may an agent do? | [policy.yml](src/controlroom/policy.yml) and [gateway.py](src/controlroom/gateway.py) |
| How does a run continue after a crash? | [engine.py](src/controlroom/engine.py) and [test_engine.py](tests/test_engine.py) |
| How is an edited log found? | [log.py](src/controlroom/log.py) |
| How is SQL from a model kept safe? | [logsql.py](src/controlroom/logsql.py) |
| Which tools are offered over MCP? | [mcp_server.py](src/controlroom/mcp_server.py) |
| What do the tests expect? | [cases.yml](src/controlroom/evals/cases.yml) |

Decisions: [the event log is the only state](docs/decisions/0001-event-log-is-the-state.md),
[rules live outside the prompt](docs/decisions/0002-rules-outside-the-prompt.md),
[SQL instead of code](docs/decisions/0003-sql-instead-of-code.md).

## Limits and next steps

- I have not scored a language model on the 18 cases yet. The adapter is tested against a fake API.
- SQLite and workers inside the web process suit one machine. For more, the log would move to
  PostgreSQL, where the same unique key on case and position keeps two workers apart.
- Users sign in with fixed tokens. A company would use its single sign-on service.
- The signatures show changed or missing events inside a case. They do not show that the newest events
  were cut off. For that, the latest signature has to be stored somewhere else regularly.

## Licence

[MIT](LICENSE)
