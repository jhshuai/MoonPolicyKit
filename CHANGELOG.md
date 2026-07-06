# Changelog

## 0.2.0

- 新增策略变更影响分析与 privilege expansion 检测。
- 保留新旧决策解释轨迹，汇总新增授权、撤销授权和未变化决策。
- 模块所有者修正为 `jhshuai/moonpolicykit`。
- CI 扩展到 Native、JavaScript、Wasm、Wasm-GC。
- 测试增至 19 项。

## 0.1.0 - 2026-06-25

- Added typed object, subject, relationship tuple, and policy rule models.
- Added direct and userset relationship resolution.
- Added parent-resource permission traversal.
- Added deny-overrides evaluation.
- Added cycle detection and maximum recursion depth.
- Added structured decision traces and JSON output.
- Added batch checks, resource filtering, and policy statistics.
- Added policy validation and deterministic audit snapshots.
- Added CLI scenario, tests, CI, security notes, and ecosystem comparison.
