# ADR 0002: Model output is a proposal; the gate is deny by default

## Status
Accepted.

## Context
Drafted threats and any future tool proposals come from a model that reads untrusted text. Trusting its fields,
or letting it approve its own actions, would turn prompt injection into authority.

## Decision
- Proposals are parsed with extra fields forbidden and checked by the same rules as the model. Only accepted proposals are usable.
- The gate decides from the registry and the recorded human approval. Claims inside a proposal, such as `approved: true`, are ignored.
- Authorization is deny by default: an action absent from the policy table is refused, and a missing role is refused.
- Downstream calls carry a service credential and a hashed subject; the caller's token is never forwarded.

## Consequences
- Injected instructions in a description change nothing except the proposals the fixture templates already produce.
- Adding a route requires adding its action to the policy table; a test fails otherwise.
