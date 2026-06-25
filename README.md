# MoonPolicyKit

MoonPolicyKit is a backend-neutral authorization foundation for MoonBit. It
models access as relationships between principals, groups, tenants, folders,
documents, and other application objects, then returns an explainable decision.

The project focuses on authorization rather than authentication. OAuth2 and
OIDC answer who signed in; MoonPolicyKit answers whether that principal may
perform an action on a specific resource.

## Planned first release

- typed object and subject references;
- relationship tuples and reusable permission rules;
- direct roles, group membership, and parent-resource inheritance;
- explicit deny with deterministic precedence;
- recursion depth and cycle protection;
- decision traces for audits, tests, and UI explanations;
- batch checks and object filtering;
- no browser, filesystem, network, or database dependency in the core.

## Status

The public API is under active construction. The repository will keep changes,
tests, issues, pull requests, and release notes traceable throughout the
competition.

## License

Apache-2.0
