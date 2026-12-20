# Agent Runtime V3 Core

`agent/` is the only Runtime V3 Kernel and Harness implementation.

- `kernel/` owns the model loop, action contract, lifecycle limits, outcomes,
  termination and settlement invariants.
- `harness/` owns context assembly, compaction, prompts, memory, delegation,
  Agent instances, role/Skill resolution, progressive disclosure and metrics.
- `runtime/` owns append-only events, checkpoints, recovery, approvals, scope,
  artifacts, adapters, operation leases and Run projections.
- `providers/` owns model and execution-provider abstractions and implementations.
- `tools/` owns the tool runtime, capability registry and domain capability packs.
- `verification/` owns evidence, Judge/verifier ports, canonical ViewModel and
  report projections.

The package uses only Runtime V3 contracts. V2 workflows, parsers, compatibility
bridges and legacy role aliases are retired and must not be reintroduced.

Canonical repository rules: [docs/design/repository-architecture.md](../docs/design/repository-architecture.md).
