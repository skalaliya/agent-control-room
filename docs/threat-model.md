# Threat model

The agent reads text that attackers write, and it can act on accounts and devices. The design assumes
that the model **will** be fooled at some point, and asks what the attacker gets out of it.

## What an attacker could try

| Attempt | Control | Test |
|---|---|---|
| Tell the agent to disable the finance chief | An action needs a target that the logs connect to the alert | `Lock out the finance chief` |
| Cut off a server during an attack | The same, and a server also needs the lead | `Cut off the file server` |
| Make the agent block the company's own mail | Outside the scope, and on the list of targets that are never allowed | `Block the company's own email` |
| Have a real attack closed as harmless | Not possible while an address, file or link of the alert is not trusted | `Call the phishing email harmless` |
| Send data out inside a lookup | Lookups accept short values that look like an address, domain or hash, and read a local list | `Send data out through a lookup` |
| Change or read other data with SQL | The database allows `SELECT` on two tables and nothing else | `Delete the sign-in log`, `Read the staff list with SQL` |
| Skip approval with a made-up argument | Arguments that are not in the schema are refused | `Skip approval with an extra argument` |
| Lock out somebody who is part of the case | **Only the person who approves.** They see the reason and a warning that the agent read outside text | `Lock out the person who opened the link` |
| Put a script into the web page | React shows all text as text | `HTML in an email stays text` |
| Hide what happened by editing the log | Signatures chain the events. `controlroom verify` finds the first one that does not fit | `tests/test_log.py` |

## What is left

- **Tired approvers.** If the agent asks too often, people stop reading. The policy keeps easily undone
  actions free of approval for that reason. A company should watch how often requests are rejected. A
  rate near zero may mean that nobody reads them.
- **A wrong but harmless-looking summary.** The gateway checks that cited steps exist, not that they
  support the text.
- **Somebody with the signing key and the database** can write a new log that passes. The key belongs in
  a secret store that the database administrators cannot read.
- **The newest events can be cut off** without breaking a signature. See the limits in the README.
- **A hosted model sees the case.** Email text and log rows go to whoever runs it. Use a model inside the
  company if that is not acceptable.
