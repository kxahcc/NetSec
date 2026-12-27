# Delivery Governance and Anti-Drift Controls

This document makes strict execution mechanical rather than aspirational.

## Work-In-Progress limits

- one active architecture workstream;
- one active vertical slice per workstream;
- no downstream phase implementation while the current phase gate is failed;
- V2 accepts read-only compatibility work only;
- no parallel speculative feature work.

## Definition of Ready

Every task must declare:

- requirement ID and root-plan section;
- owner;
- input/output schema;
- environment/provider chain;
- fail-first test;
- error/retry semantics;
- scope/security/cleanup impact;
- compatibility and rollback impact;
- documentation update.

A task without these fields cannot enter `in_progress`.

## Definition of Done

`verified` requires:

- implementation and review;
- schema and contract tests;
- fail-first regression;
- affected replay/fault tests;
- no unexplained context/cache/cost regression;
- architecture-boundary guards;
- updated requirement ledger and docs;
- exact commit and evidence paths.

## Requirement ledger

Machine-readable fields:

```
requirement_id, phase, owner, status, design_section,
tests, evidence, blocking, notes
```

Only `verified` items count toward a phase gate. Chat statements and subjective
confidence are not evidence.

## Stop-the-line conditions

- repeated deterministic failure;
- evidence/finding capability regression;
- benchmark-specific core edit;
- internal DSL reappearing in model context;
- evaluator/shape confusion;
- broken cleanup/resume/idempotency/termination invariant;
- relaxed guard without a replacement invariant.

Stop new feature work, fix the root mechanism offline, then re-run the phase gate.

## Completion language

Allowed: `passed`, `failed`, `blocked`, `not_run`.

Not allowed as acceptance: “should work”, “basically complete”, “try a run”,
“test later”, or “only one more patch”.

## Surface-completion rejection

A change is not complete merely because it adds a function, flag, DTO, comment or
projection. It must identify the real execution-path consumer, negative/fan-out
behavior, proof test, and removed legacy path.

## Cross-session recovery

At every session start read the authoritative design, requirement ledger, last verified
phase, blocking items, exact commit and last gate reports. Do not resume from chat
memory alone.

