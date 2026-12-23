# Architecture

## One case from start to end

Alert A-203: somebody reports a password email, after opening the link in it.

1. An analyst starts the case. The engine works out from the logs which people, devices and domains are
   connected to the alert, and writes this **scope** into the first event. The model has no say in it.
2. The model asks for the procedure, then for the email, the link's reputation and the sign-ins. These
   are read-only, so the gateway checks the arguments and lets them through.
3. The email was written by an outsider. The log marks that result as untrusted, and it stays marked
   for the rest of the case.
4. The model asks to block the sender's domain. The policy needs no approval for that, because it is
   easy to undo.
5. The model asks to sign the user out everywhere. The gateway writes an approval request with a
   digest of the exact arguments. The worker lets go of the case, so waiting costs nothing.
6. The analyst sees the action, the reason and a warning about the untrusted text, and approves. The
   answer carries the digest that was on the screen. If it does not match, nothing happens.
7. The next worker finds the approval in the log and carries out the call.
8. The model closes the case and cites the steps that support the verdict. The gateway checks that
   those steps exist.

## Parts

| Part | Job | Knows nothing about |
|---|---|---|
| `log.py` | Append, sign and check events. Hand out leases | What the events mean |
| `state.py` | Turn a list of events into the state of a run | Databases, models |
| `engine.py` | Decide the next step and record it | Which calls are allowed |
| `gateway.py` | Refuse, allow or ask for approval | How the model works |
| `models/` | Propose the next call | Policy, approvals, storage |
| `mcp_server.py` | Offer the company's tools over MCP | Agents |
| `api.py` | Sign-in, HTTP, background workers | How decisions are made |

## When something fails

| Failure | What happens |
|---|---|
| The process stops during a tool call | The log has a start without a result, so the next worker makes the call again. The tool sees the same key and does not act twice |
| Two workers pick up the same case | A lease lets one of them in. If a lease runs out too early, both try to write the same position and the database refuses the second |
| A person answers while a worker writes | The same rule applies. One write wins and the other side reads again |
| The model's API is down | Three attempts, then the case goes to a person |
| The model repeats mistakes or runs in circles | After 4 refused calls, 16 steps or 60,000 tokens the case goes to a person |
| Nobody answers an approval | It expires after four hours. The agent is told and has to finish without the action |
| A tool returns an error | The model sees the error as the result and can try something else |

## What leaves the process

Traces have one span for each model answer and tool call, with names, times and token counts. They
hold no email text or log rows, because traces are usually open to more people than security cases.
