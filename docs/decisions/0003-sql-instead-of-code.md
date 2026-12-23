# 3. SQL instead of code

**Decision.** For questions that the fixed tools do not answer, the agent may write SQL. It may not run
code or shell commands.

**Why.** The open questions in an investigation are about logs: who else, how often, since when. SQL
answers them, and a database can enforce limits on it. SQLite calls an authorizer for every table,
column and function while it prepares a statement. The check does not depend on understanding the query's
text, so comments, nested queries and odd spelling do not get around it.

**Alternatives.** Python in a sandbox could do more, such as decoding a script. A safe sandbox needs its
own machine or micro virtual machine, no network and constant patching. Nothing in these cases needs it.

**Cost.** The limits belong to SQLite. On a warehouse the same rule would be a separate read-only role
with access to two views, a statement timeout and a row limit.
