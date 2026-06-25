# Public development tracking

## Baseline delivered

- [x] Project scope and license
- [x] Relationship tuple model
- [x] Direct permission rules
- [x] Group and nested userset expansion
- [x] Parent-resource traversal
- [x] Explicit deny precedence
- [x] Cycle and depth protection
- [x] Explainable decision trace
- [x] Batch checks and resource filtering
- [x] Validation and audit snapshot
- [x] CLI example
- [x] Automated tests and CI
- [x] Mooncakes ecosystem review

## Suggested public issues

1. Add benchmark fixtures for 1K, 10K, and 100K tuples.
2. Design a `TupleReader` trait for custom storage.
3. Define a source-located policy text grammar.
4. Add conformance fixtures for nested groups and deny precedence.
5. Compare array scanning and indexed lookup across backends.

Milestones, implementation discussions, and behavior changes should be linked
from issues or pull requests. Release notes summarize completed public work.
