# Multi-tenant SaaS example

This example models a collaborative product with organizations, teams,
projects, and documents.

## Relationships

```text
organization:acme#admin@user:alice
organization:acme#member@team:platform#member
team:platform#member@user:bob
project:moon#organization@organization:acme
project:moon#editor@team:platform#member
document:roadmap#parent@project:moon
document:roadmap#blocked@user:eve
```

## Permission rules

```text
organization.manage <- admin
organization.view <- member
project.edit <- editor
project.view <- organization.view
document.edit <- parent.edit
document.view <- parent.view
document.view !- blocked
```

The last rule is an explicit deny. If a user receives access through a team or
organization but also appears in `blocked`, the deny result wins and the trace
shows both paths.

## Useful application flows

- `check`: protect a single API operation;
- `check_many`: evaluate a page of heterogeneous actions;
- `filter_allowed`: remove inaccessible search or list results;
- `validate`: reject a malformed policy during deployment;
- `to_json`: attach a deterministic policy snapshot to an audit record.

Storage adapters can translate database rows into `RelationTuple` values
without changing the evaluation API.
