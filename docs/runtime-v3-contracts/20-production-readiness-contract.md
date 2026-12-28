# Production Readiness Contract

Status: **current contract**.

Authority: `docs/design/runtime-v3-authoritative-design.md` and the Runtime V3 executable contracts.
Historical acceptance evidence belongs in [the production-readiness audit](../audit/v3-production-readiness-audit.md).

## Admission rule

A release candidate is admissible only when one exact clean commit satisfies all of the following:

1. every blocking entry in `requirement-ledger.json` is verified with no unresolved phase blocker;
2. the offline release regression, guard, golden/fault, holdout and frontend build checks pass;
3. the production build artifacts and isolated installation smoke checks pass;
4. live or external checks that were not executed remain explicitly reported as not run or boundary-limited;
5. the finding, evidence, terminal-state and report chain is complete for the committed product surface.

## Required controls

### Scope authority

Product Run creation derives network scope from the immutable project/session authorization snapshot. Caller supplied scope
fields cannot widen it, and scheme-less `host:port/path` values retain their full target identity.

### Terminal authority

A verifier or official evaluator owns terminal acceptance. Delivery 2xx, model prose or a missing verifier cannot turn an
unverified or rejected result into success.

### Lifecycle and recovery

Run lifecycle intent, pause/resume/cancel controls, approvals, checkpoints and active leases survive restart without creating
a second execution owner.

### Single-writer lease

Only the current lease holder can advance a Run. Expired, released or superseded holders are fenced from writing events,
claims, cleanup proof or terminal state.

### Resource and cache ratchet

Context watermarks, compaction targets, provider cache replay, tool/store bounds, budgets and capability baselines are
measured and cannot regress below frozen gates. Missing telemetry is reported as missing, not zero.

### Execution environment and MCP

Capabilities run in the selected environment. Missing remote browser, remote Python worker, container or MCP prerequisites
never silently fall back to the host. Readiness distinguishes configured, probed and unavailable states.

### Capability packs

Domain packs are declarative manifests with provider handlers, argument validation, effect classification, output kinds and
canonical normalizers. Adding a domain must not modify Kernel, Judge, settlement or frontend business logic.

### Approval contract

Approval decisions bind action, target, risk, scope hash and expiry, and recover from durable events without relaxing a
denied or expired scope.

### Frontend controls

The Web UI consumes Run ViewModels and product APIs for timeline, evidence, approvals, artifact downloads, budget
continuation, pagination and recoverable failures. It does not maintain a second execution state machine.

### Atomic task binding

Project, WorkSession, execution environment, model/route, capability packs, material manifest, evaluator and budget are
resolved and frozen atomically before execution.

### Artifact delivery

Large or binary results remain content-addressed artifacts with integrity readback. Model-visible context receives bounded
pointers and redacted excerpts, never untracked raw state or silent truncation.

### Event schema durability

Run events are append-only, schema-versioned, idempotent and sufficient to reconstruct lifecycle and terminal truth after
restart.

### Judge audit identity

Model-backed Judge/Verifier calls record provider identity, model, route, reasoning and prompt/evidence provenance without
leaking credentials or holding private reasoning text.

## Evidence ownership

- Requirements and pass/fail status: `requirement-ledger.json` and current phase closure ledger;
- contracts and guard rules: `docs/runtime-v3-contracts/` and `tests/guard/`;
- historical assessments and exact commits: `docs/audit/`.

An unverified external integration may be accepted only as an explicit operator boundary; it must remain visible as
`unverified`, `unavailable`, `blocked` or `not_run` and cannot be described as passed.
