# MoonPolicyKit API

MoonPolicyKit provides explainable relationship-based authorization primitives
for MoonBit applications.

## Core API

- `ObjectRef::new`
- `SubjectRef::direct`
- `SubjectRef::userset`
- `RelationTuple::new`
- `PolicyRule::direct_allow`
- `PolicyRule::direct_deny`
- `PolicyRule::traverse_allow`
- `PolicyRule::traverse_deny`
- `PolicyEngine::check`
- `PolicyEngine::check_many`
- `PolicyEngine::filter_allowed`
- `PolicyEngine::validate`
- `PolicyEngine::stats`
- `PolicyEngine::to_json`

`CheckResult` includes the final decision, reason, traversal depth, cycle flag,
and proof steps used to reach the decision.
