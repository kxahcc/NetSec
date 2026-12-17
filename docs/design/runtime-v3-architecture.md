# Runtime V3 architecture and migration

Status: active design; Runtime V3 is the sole product execution owner. The V2
Host execution runtime and its compatibility switches are physically removed
from the product tree and release package.

The complete product plan is kept at the repository root in `最终改进方案.md`.
This document records the implementation invariants that code and review must
enforce.

## Product boundary

Adding a target, benchmark, CTF challenge, repository audit or training task may
add configuration, capability packs and adapters. It must not require changes to
the Agent kernel, evidence conversion, Judge, terminal-state semantics or frontend
business logic.

Historical V2 regression scenarios are retained only as an explicit, non-product
test fixture under `tests/fixtures/netsec_legacy_v2_runtime`. Tests are excluded
from release archives, product code cannot import the fixture, and no live or
operator path can select V2 execution.

## Ownership

| Owner | Responsibilities |
| --- | --- |
| Model | objective interpretation, exploration, tool selection, reflection, optional semantic claims |
| Capability runtime | validate tool input, enforce scope/policy, execute locally or through MCP, normalize observations |
| Platform | evidence identity, artifact binding, mutations, cleanup, evaluator verdict, canonical state and provenance |
| Verifier/Judge | determine whether evidence supports the model's semantic claim |
| Report runtime | generate findings and reports from accepted evidence |
| Task adapter | objective, environment, capability selection and evaluator/submission mechanics |

## Model-facing protocol

The model receives a compact stable context and may emit only high-level actions:

- `tool`
- `observation`
- `submit_solution`
- `finish`
- `ask`

Internal obligation IDs, debt IDs, settlement flags, repair shapes and report
field requirements are never part of this protocol. Tool errors and evaluator
feedback are returned as ordinary observations.

A model `finish` action is only a completion proposal. It may become successful
only through the platform Verifier, objective evaluator or another declared
authoritative completion service. Without such a verifier the run must end as a
truthful partial, never as model-self-reported success.

## Internal event model

The durable source of truth is an append-only run event stream. At minimum:

- run started/terminal
- model decision
- tool started/completed/failed
- observation recorded
- artifact created
- evidence bound
- semantic claim submitted
- verdict recorded
- evaluator feedback recorded
- cleanup completed
- report completed

Projections are deterministic read models. They may not become alternate truth.

## Lightweight default

The default V3 profile is local and lightweight:

- SQLite state store
- filesystem artifacts
- no embedding, reranker, search index or knowledge graph
- no automatic Skill or Knowledge lookup
- capability packs are opt-in except shell, files, web and browser

MCP and knowledge are optional capability providers. A challenge must run without
the full product data stack unless its adapter explicitly requires it.

Tool provisioning is system-first: Kali packages and already-installed binaries
are the default provider. Runtime V3 does not vendor duplicate tool installations
unless a deployment genuinely lacks the capability. Package, temporary and
artifacts retention are bounded so repeated tool bootstraps cannot exhaust the
host disk.

## Execution environments

The agent core never assumes that capability execution happens on the development
Kali VM. A capability declares an ordered provider chain, for example native
process, platform API, remote MCP and Python runtime. Environment detection selects
the first available provider and unavailable capabilities become observations.

Supported deployment shapes are local full, portable container, platform
sandbox/remote tools, self-hosted API and an optional minimal VM. The complete
development Kali image is never the submission artifact. Container and sandbox
profiles use SQLite, filesystem artifacts and only their declared capability packs.

## Migration and rollback strategy

1. The product tree, package manifest and release archive contain no V2
   execution module, scheduler, worker, compatibility route or runtime switch.
2. V3 uses independent run/event tables and is the only writer of execution truth.
3. Cockpit, Task Center and Reports render the canonical V3 run/evidence/report
   surfaces; old execution conversations are not an operator entry point.
4. Historical V2 traces remain immutable replay fixtures only (`tests/fixtures`),
   excluded from packaged artifacts and unreachable from product imports.
5. Rollback selects the last approved clean V3 release. It never restores V2
   execution or rewrites already-persisted V3 events.

## Release gates

V3 is not releasable until the same kernel passes ordinary Web, benchmark,
CTF-flag, white-box source audit, cryptography and binary/reverse scenarios,
including pause/resume, tool failure recovery, mutation rollback and evaluator
pending/rejected/accepted handling.

No target name, benchmark ID, flag pattern or evaluator URL may appear in Agent
kernel logic.

