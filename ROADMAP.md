# Roadmap

## 0.2 - Indexed evaluation

- pluggable tuple reader trait;
- relation and object indexes;
- benchmark corpus for wide and deep relationship graphs;
- stable decision identifiers for audit correlation.

## 0.3 - Policy authoring

- compact policy text format;
- parser diagnostics with source locations;
- schema validation for object kinds and relations;
- migration checks between policy versions.

## 0.4 - Integration

- optional JSON import and export package;
- example adapters for SQL and key-value storage;
- WebAssembly authorization playground;
- conformance fixtures for third-party adapters.

## Quality targets

- deterministic behavior across supported MoonBit backends;
- deny and cycle behavior covered by regression tests;
- benchmark changes recorded with reproducible inputs;
- no platform I/O dependency in the core package.
