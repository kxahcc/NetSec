# Runtime V3 Production Readiness Audit

Current contract: [20-production-readiness-contract.md](../runtime-v3-contracts/20-production-readiness-contract.md).

Audit baseline: `f9834d3924f7fb7b01bece99e2887bd1e90178f3`; remediation checkpoint: `runtime-v3` working tree, 2026-12-10.

Authority: `docs/design/runtime-v3-authoritative-design.md` and the Runtime V3 executable contracts.

## Verdict

`passed for the offline production release gate; live acceptance not run`.

The exact clean code commit `41b6935b7` passed the full release regression:
5027 unit tests, guards, deterministic replay, frontend typecheck/build, and an
empty failure list. This audit/ledger-only follow-up is re-certified by the same
full gate on its own exact commit. No live target or benchmark was started.

## Remediation status

The first production-safety slice has closed three findings at this audit's next
implementation checkpoint:

- product V3 run creation is engagement-scoped and no longer trusts caller scope;
- V3 startup and control-plane task creation are one backend operation;
- model Judge decisions record prompt SHA-256 and identity.

Additionally, ordinary tasks now compile an OutcomeContract and finish requires
an accepted semantic verdict. CTF/benchmark runs compile a declarative adapter
and attach its official evaluator to the same kernel; unknown adapters and
out-of-scope evaluator endpoints still fail closed.

The durable-lifecycle slice additionally closes:

- single-writer lease acquisition, renewal and release in the product manager;
- durable pause/resume/cancel control with explicit API and frontend controls;
- startup rehydration plus a periodic supervisor for nonterminal runs;
- durable approval decisions recoverable after restart;
- approval scope hashes and expiry timestamps;
- persisted RunEvent schema_version.

The initial audit found that kernel-level facts were not sufficient for the
default product path. The remediation now wires the product manager, stable
ViewModel, lifecycle controls, approvals and release admission through those
same durable facts. Kernel-level tests remain evidence only at kernel scope.

The previous ledger over-counted kernel-level and fixture-level tests as
product-level verification. A passing release regression suite proves that the
implemented tests are stable; it does not prove that untested product paths
exist.

## P0 blockers

### Scope authority [closed]

The former standalone Run create path accepted caller-supplied `target` and
`scope_targets`, allowing `RuntimeV3RunManager` to build `ScopeEnvelope` without
checking an immutable project scope snapshot. That route is retired; Run launch
is now scoped by WorkSession and Project ownership and derives execution scope
from the project's frozen authorization snapshot.

Required: derive and verify the execution scope from control-plane authority,
not from the run request.

### Terminal authority [closed]

The product manager now compiles ordinary tasks and declarative adapters, binds
the adapter's task type/target, proof sink and optional independent oracle to the
authorized scope, and attaches a compiled official evaluator for
CTF/benchmark. A proof-sink 2xx is delivery evidence, not success when an oracle
is declared. The verifier requires an accepted semantic verdict for ordinary
completion. Adapter catalog loading, out-of-scope rejection, two-phase oracle
completion, public `submit_solution` exposure, operator-provided adapter context
and evaluator attachment are covered by product tests. `TaskSpec.allowed_actions`
is now the single action surface consumed by Context, model prompt and Kernel;
adapter environment and termination declarations are likewise checked for runtime
consumption before execution.

### Lifecycle and recovery [closed]

Historical finding: the first product manager exposed only start and approval,
kept recovery state in process memory, and could not adopt an interrupted run.
Current implementation persists lifecycle intent, acquires a lease, exposes
pause/resume/cancel, rehydrates nonterminal runs, supervises interrupted work and
restores approval decisions from the event stream before accepting a new decision.

### Single-writer lease [closed]

Historical finding: the event store had leases but the product manager did not
acquire them. The current product manager acquires and renews one lease per run,
so duplicate workers fail closed before execution. Append checks the current
owner rather than rejecting the same owner solely because wall time passed: a
host sleep or clock jump may leave the row expired, but no other worker may take
over until acquiring it, at which point the old owner is fenced out. Transient
renewal failures retry inside the lease window instead of immediately cancelling
an otherwise healthy run.

### Resource and cache ratchet [closed; bootstrap baseline]

Provider usage is normalized and durably attached to planner calls, Judge calls
and malformed-output calls. RunSummary now carries provider/model identity,
prompt/cached/uncached/completion tokens, cache ratio, estimated cost, contract
failures and duplicate accepted tool actions. `runtime_v3_metrics_gate.py`
fails closed on missing, inconsistent or regressed values, and resume is frozen
to the model binding captured at run creation. A checked-in bootstrap budget
uses the product release floor of 90% cache, zero contract failures and zero
duplicate actions; the first accepted run must replace it with measured
median/worst-case values and may not silently loosen it.

## P1 blockers

### Execution environment and MCP [closed]

The effective environment is persisted in RunSpec metadata and restored on
resume. Configuration can select local VM, container, platform sandbox, remote
MCP or hybrid. Approved and enabled MCP catalogs are registered into the same
product capability registry, MCP-only execution has a real product test, and
pre-authorized environments emit durable automatic approval events.

### Capability packs [closed]

Real handlers and schemas now cover HTTP, source, process, crypto, binary,
forensics and AD. Generic process execution routes through the selected local,
container or strict remote-SSH environment, so installed Kali CLIs are available
without hard-coding individual challenge tools. Playwright browser inspection
and interaction are product-wired, approved MCP tools share the same registry,
the seven-domain real holdout passes, and the portable image includes core CLI
utilities plus optional Chromium.

### Approval contract [closed]

Current implementation binds approval identity to action hash, target, risk and
scope hash. The original expiry is durable, repeated reads cannot extend it,
expired or unknown approvals cannot be approved later, and pending decisions are
restored from the event stream after restart. The ViewModel and frontend expose
approval status and operator decisions.

### Frontend controls [closed]

The shared V3 panel renders projections, polls planned/running/paused states,
maintains an authenticated cursor-based SSE connection with reconnect, and
exposes pause/resume/cancel plus approval decisions. Approval and evaluator state
come from the ViewModel, not client inference.

### Atomic task binding [closed]

Historical finding: the Host UI created a run and then attempted to create the
linked task separately. The current endpoint establishes run and task identity in
one control-plane operation before execution starts.

### Artifact delivery [closed]

The V3 API exposes a tenant-authorized run-bound download route. The manager
resolves the artifact inside that run, reads the content-addressed file,
recomputes SHA-256 and returns no-store/nosniff headers.

### Event schema durability [closed]

`RunEvent.schema_version` is persisted in the SQLite event row and participates
in the event hash/provenance chain. Rehydration returns the stored schema
identity rather than the current model default.

### Judge audit identity [closed]

Model Judge decisions carry identity and evidence, but `prompt_sha256` remains
empty even though the executable contract requires prompt/hash auditability.

## Test-evidence correction

`test_runtime_v3_cross_domain_holdout.py` verifies routing through one kernel
using fake tools. It is retained only as a routing/contract fixture, not a
capability holdout.

`test_runtime_v3_real_domain_holdout.py` is the capability proof: the same
manager/kernel executes actual Web/API HTTP transports, source-file reads,
crypto transforms, binary inspection, forensic inspection and AD lookup;
evidence is generated by the canonical ledger and accepted through the same
Judge/Verifier path.

`test_runtime_v3_adapter_config.py` and the product CTF test prove that a new
challenge changes YAML/task data and compiles an official evaluator without
editing Agent kernel, Judge, termination or frontend business logic.

The headless container smoke uses a scripted provider. It verifies packaging and
SQLite compatibility, not a real model/tool solving path.

The ledger verifier checks JSON shape, file existence and test paths. It cannot
infer whether a test exercises the production consumer.

## Post-audit remediation (2026-12-14)

The follow-up full-system audit found implementation gaps that were not visible
to the previous documentation/ledger checks. The following code-level gaps are
now closed by fail-first tests:

- task type and Agent profile no longer filter the executable capability catalog;
- model action + observation history is append-only and projected with assistant
  and user roles;
- the product manager's lease is bound into Kernel event appends, and a previous
  owner cannot write after takeover;
- persistent shell observations carry the real non-zero exit code;
- unknown MCP effects fail closed unless `readOnlyHint` is explicit;
- truncated output is readable through `artifact.read` and opaque
  `artifact_ref` paging;
- evaluator/oracle endpoints use adapter-declared control scope rather than
  being mixed into attack-target scope;
- the Host page no longer renders legacy obligation/recovery panels;
- the portable CLI includes an OpenAI-compatible provider and a real
  tool/observation loop rather than only a scripted smoke path.
- Web/API product runs can stage a validated declarative task package into a
  run-specific workspace.

The follow-up execution-environment slice now closes the previous missing
container route:

- `shell.exec` uses the selected environment runner instead of always opening a
  Host shell;
- container `docker` mode applies a read-only root, workspace-only writable bind,
  dropped capabilities, `no-new-privileges`, resource limits, a bounded tmpfs and
  `none`/explicit network selection;
- container `current` mode represents the already-submitted Agent container and
  does not imply Docker-in-Docker;
- SSH runner calls map the task workspace to an explicit remote workspace and
  reject outside paths;
- free-form shell is conservatively classified as an external side effect;
- task-package staging rejects symlinks, special files and path escape.

An actual Docker smoke executed an Alpine command as UID/GID 65532, read the
mounted workspace and wrote back through the bind mount without bypassing the
container. Workspace paths must be under a directory shared with the container
engine; the configured runtime workspace is the supported deployment location.

Remaining release blockers are not represented as passed:

- `operator_trusted` local-Kali execution is still an explicit trusted operator
  boundary rather than an OS-level per-command egress allow-list;
- no live provider/target run has certified the 90% cache floor, capability
  count or terminal success after these changes. The cached metrics baseline
  remains a bootstrap budget until a separately authorized acceptance run.

No live run was started by this remediation.

## Required production ledger semantics

Every requirement must identify one verification scope:

- `kernel`: isolated runtime semantics;
- `adapter`: adapter/contract semantics;
- `product`: default API, frontend, CLI and persistence path;
- `live`: real target/benchmark evidence.

Only `product` and `live` evidence may close the corresponding production
blocker. A `kernel` or `adapter` test cannot mark a product blocker verified.
