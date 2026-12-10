# Runtime V3 Production Readiness Audit

Audit baseline: `f9834d3924f7fb7b01bece99e2887bd1e90178f3`

Authority: root `最终改进方案.md` and the Runtime V3 executable contracts.

## Verdict

`blocked`.

## Remediation status

The first production-safety slice has closed three findings at this audit's next
implementation checkpoint:

- product V3 run creation is engagement-scoped and no longer trusts caller scope;
- V3 startup and control-plane task creation are one backend operation;
- model Judge decisions record prompt SHA-256 and identity.

Additionally, ordinary tasks now compile an OutcomeContract and finish requires
an accepted semantic verdict. CTF/benchmark start fails closed until a real
evaluator adapter is supplied. Evaluator-backed completion remains a blocker,
but the previous false-success path is closed.

The kernel, durable RunEvent store, evidence ledger and isolated capability
contracts exist and pass their unit tests. The default product execution path
does not yet satisfy the production contract.

The previous ledger over-counted kernel-level and fixture-level tests as
product-level verification. A passing release regression suite proves that the
implemented tests are stable; it does not prove that untested product paths
exist.

## P0 blockers

### Scope authority [closed]

`POST /runtime-v3/runs` accepts caller-supplied `target` and `scope_targets`.
`RuntimeV3RunManager` builds `ScopeEnvelope` from those values without checking
the engagement's immutable scope snapshot. The route path is not engagement
owner-scoped, so body `engagement_id` is not sufficient tenant authorization.

Required: derive and verify the execution scope from control-plane authority,
not from the run request.

### Terminal authority [partially closed]

The default manager creates a plain `TaskSpec` for every task type. It does not
compile an adapter `OutcomeContract` and does not supply an evaluator. A
`task_type=benchmark` or `task_type=ctf` request therefore has no official
external verdict requirement in the product path.

`EvidenceBackedVerifier` accepts any non-empty evidence set. It does not require
an accepted semantic claim, accepted verdict or official evaluator response.

Required: CTF/benchmark success only through official evaluator acceptance;
ordinary objective success only through the compiled OutcomeContract.

### Lifecycle and recovery [blocked]

The kernel supports cancellation and implicit checkpoint resume. The product
manager exposes only start and approval. There is no pause, resume, cancel,
startup rehydration, supervisor or stale-run recovery API.

The manager executes work in a daemon thread and keeps tool/approval runtime
state in process memory. A process restart can preserve events but cannot resume
or decide approvals for the interrupted run.

### Single-writer lease [blocked]

The EventStore implements leases and tests them, but the default execution
manager never acquires one. Two runtime processes can attempt the same run.

### Resource and cache ratchet [blocked]

The production model call discards provider usage. V3 RunSummary/ViewModel carry
no prompt tokens, cached tokens, uncached tokens, cost, contract-failure count or
duplicate-action metrics. The release standard requiring a V3 cache/turn/cost
ratchet is therefore not implemented.

## P1 blockers

### Execution environment and MCP [blocked]

The default manager always constructs `ExecutionEnvironmentKind.LOCAL_VM`.
`McpBridge` exists only as an isolated adapter; the product manager never wires
MCP, platform sandbox, container or remote capability providers.

### Capability packs [blocked]

The current packs provide generic HTTP, process, file, basic crypto/string/hash
operations. They are not connected to the existing Kali tool registry, browser,
nmap/ffuf/sqlmap/nuclei, Ghidra/radare/gdb or competition tool services. The
container contains only the Python runtime and minimal Python dependencies.

### Approval contract [blocked]

Approval identity currently binds action hash, target and risk. The executable
contract also requires scope hash and expiry, plus durable recovery of pending
approvals after restart. Those are missing.

### Frontend controls [blocked]

The shared V3 panel renders projections and polls while status is `running`.
It has no pause/resume/cancel, approval controls, evaluator feedback controls or
cursor-based streaming reconnect. A run whose first read is still `planned` can
stop polling before execution begins.

### Atomic task binding [closed]

The Host UI starts a run and then performs a second request to create the linked
control-plane task. Failure of the second request leaves an orphan running run.

### Artifact delivery [blocked]

Artifact metadata is projected, but there is no controlled V3 artifact content
download route in the default API.

### Event schema durability [blocked]

`RunEvent.schema_version` is defined in the model but is not stored in the
SQLite event row. Rehydrated historical events receive the current model default
instead of their original durable schema identity.

### Judge audit identity [closed]

Model Judge decisions carry identity and evidence, but `prompt_sha256` remains
empty even though the executable contract requires prompt/hash auditability.

## Test-evidence correction

`test_runtime_v3_cross_domain_holdout.py` verifies routing through one kernel
using fake tools. It is a routing/contract fixture, not a capability holdout.

The headless container smoke uses a scripted provider. It verifies packaging and
SQLite compatibility, not a real model/tool solving path.

The ledger verifier checks JSON shape, file existence and test paths. It cannot
infer whether a test exercises the production consumer.

## Required production ledger semantics

Every requirement must identify one verification scope:

- `kernel`: isolated runtime semantics;
- `adapter`: adapter/contract semantics;
- `product`: default API, frontend, CLI and persistence path;
- `live`: real target/benchmark evidence.

Only `product` and `live` evidence may close the corresponding production
blocker. A `kernel` or `adapter` test cannot mark a product blocker verified.
