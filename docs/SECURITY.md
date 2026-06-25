# Security model

MoonPolicyKit is an authorization decision component, not a complete security
boundary.

## Defaults

- No matching rule means no access.
- Any matching deny overrides matching allows.
- Duplicate tuples and rules are ignored.
- Relationship cycles do not grant access.
- Evaluation stops beyond the configured maximum depth.

## Caller responsibilities

- authenticate the principal before checking authorization;
- use stable, tenant-scoped object identifiers;
- validate policy updates before activation;
- keep policy snapshots and decision traces free of unnecessary secrets;
- enforce the returned decision at every protected operation;
- keep storage reads consistent enough for the application's threat model.

## Non-goals

The in-memory store is not a distributed authorization database. The first
release does not provide revocation propagation guarantees, cryptographic
tokens, policy signing, or side-channel resistance.
