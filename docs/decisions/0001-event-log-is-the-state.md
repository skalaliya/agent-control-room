# 1. The event log is the only state

**Decision.** A run has no status column. Its events are appended to a log, and its state is worked out
by replaying them.

**Why.** A case can wait hours for an approval, and the process may restart in that time. If state and
history are stored apart, a crash between the two writes leaves them in disagreement. With one log there
is nothing to disagree with. The same log is the audit trail and what the web page shows.

**Alternatives.** An agent framework with checkpoints stores a snapshot of its internals after each step.
That resumes well, but the snapshot is hard to read for an auditor and tied to the framework's version. A
workflow engine such as Temporal does the same job as this log and does it at scale. It would be my
choice for many workflows across teams. For one workflow it is a second system to run.

**Cost.** Each step reads the whole run again. A run has at most a few dozen events, so this takes about
a millisecond. Event formats can only be extended, because old runs have to stay readable.
