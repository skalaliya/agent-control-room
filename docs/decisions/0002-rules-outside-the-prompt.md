# 2. Rules live outside the prompt

**Decision.** The prompt explains the job. Every rule that must hold is code in the gateway.

**Why.** Instructions and data reach a model as the same kind of text, so an email can contain
instructions, and no wording prevents that reliably. The gateway never sees the email's text. It sees a
tool, arguments and facts from the logs.

The scope matters most. It is worked out before the model reads anything, so a hidden instruction cannot
widen it.

**Alternatives.** A second model that looks for injected instructions catches many of them, but not all,
and an attacker can keep trying. It would be a useful extra layer and not a replacement.

**Cost.** The scope is sometimes too narrow. If an attacker moves to an account that the alert's own
address never touched, the agent cannot act on it. It has to hand the case to a person, which is the
right way to be wrong.
