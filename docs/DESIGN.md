# Design

## Goal

Provide a compact, backend-neutral authorization kernel that can be embedded in
MoonBit services, WebAssembly applications, command-line tools, and tests.

## Model

A relationship tuple has the form:

```text
object#relation@subject
```

Examples:

```text
group:developers#member@user:alice
folder:engineering#viewer@group:developers#member
document:roadmap#parent@folder:engineering
```

A direct rule maps an object relation to a permission. A traversal rule follows
an object relation and evaluates another permission on the referenced object.
This small model covers direct ownership, groups, nested groups, folders,
projects, tenants, and organization inheritance without hard-coding a specific
application schema.

## Evaluation

1. Select rules matching the requested object kind and permission.
2. Resolve direct relationships and usersets recursively.
3. Follow traversal rules to parent or container objects.
4. Collect every matching allow and deny effect.
5. Apply deny-overrides precedence.
6. Return a structured result with the visited proof steps.

Cycles are detected using query keys. A configurable recursion limit provides a
second bound against malformed or unexpectedly deep relationship graphs.

## Deliberate constraints

- The core performs no I/O.
- The core stores data in arrays for portability and deterministic behavior.
- It does not parse OAuth tokens or authenticate users.
- It does not claim distributed consistency or Zanzibar-scale storage.
- Database adapters and indexed stores belong in separate packages.

These constraints keep the first release auditable and portable while leaving
clear extension points for production storage and indexing.
