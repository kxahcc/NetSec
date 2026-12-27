# Phase 5: Task and Benchmark Adapters

Authority: `docs/design/runtime-v3-authoritative-design.md`, Phase 5.

## Adapter contract

Adapters declare only:

- adapter identity/version;
- task type and objective;
- authorized target binding (`fixed`, `dynamic` or `none`) and environment ID;
- capability IDs or capability packs;
- OutcomeContract;
- optional submission and evaluator response mapping;
- termination policy.

### Target binding

`target_mode: fixed` requires a declared target and authorizes that target
through the project scope. `target_mode: dynamic` lets the Run supply an
authorized target; existing product callers may still use the project default
target. `target_mode: none` declares a workspace-only task: the Run keeps an
empty target and empty network scope, never inherits a project root as a fake
target, and local process side effects use the task workspace lifecycle.

The catalog exposes `target`, `target_mode` and `has_evaluator` so the product
composer can show a fixed target, edit a dynamic target or hide/clear the target
for workspace-only adapters. Target mode is a typed adapter contract, not a
benchmark- or task-name branch.

`target_lifecycle: ephemeral` is a separate, explicit contract for evaluated
`ctf/benchmark` adapters. It requires `managed_target` and a matching isolated
`environment_id`, rejects caller-supplied targets, and is exposed in the catalog
with `target_lifecycle` and `environment_id`. The platform provisions, verifies,
recovers and disposes the target; the model does not own per-action rollback of a
disposable challenge container. Persistent adapters retain the original safety
semantics and default to `target_lifecycle: persistent`.

They do not contain kernel branches, finding generation, Judge logic or report
field schemas.

## Evaluator contract

The evaluator is a platform port, isolated from ordinary target tools.
Submission payloads are built from adapter-declared templates. Official
accepted/pending/rejected/unknown mapping is explicit and independently scoped.
Only accepted creates evaluator success; pending pauses; all other values cannot
complete successfully.

HTTP status is not an official verdict by default. A missing status field remains
`unknown` even for HTTP 200. A transport-only evaluator may accept an HTTP status
only when its response contract explicitly sets
`accept_http_status_when_status_missing: true`. Accepted, pending and rejected
vocabularies must not overlap.

Official evaluator feedback is projected to the next model turn through a
model-visible DTO (`status`, `message`, `submission_id`, `score`) without internal
observation/artifact handles. Rejected, unknown and unreachable feedback remains
available for the Agent to revise its solution while budget remains; pending
pauses through the normal evaluator-pending terminal path.

Adapters may also declare `submission.body_mode: solution_json` when the
official proof sink requires the model-authored JSON object as the top-level
body. A separate `oracle` contract can poll an independent grader after proof
delivery. In that mode a 2xx proof-sink response only proves delivery; success
still requires an accepted oracle verdict. Submission and oracle URLs use a
separate declarative control-endpoint scope. They do not have to be members of
the attack-target scope, because official graders normally live on another
origin. They must still be contained by the adapter's evaluator `scope_targets`,
and target tools never inherit that control scope.

Oracle polling is deadline-bounded, uses the remaining deadline as the request
timeout cap, returns `pending` when the official verdict remains unavailable by
deadline, and treats non-accepted oracle HTTP statuses as `unreachable` rather
than reinterpreting an HTTP error body as success.

Unknown adapter config/response fields and unsupported schema versions fail at
the configuration boundary. Duplicate adapter IDs fail both in YAML loading and
programmatic registry registration.

## Compatibility

Web/API tasks without evaluators remain verifier/operator terminated and may be
truthful partial. CTF and benchmark tasks require official evaluator acceptance.
Adding or replacing an adapter must not modify AgentKernel, termination, Judge,
finding identity or report logic.

Adapter compilation is audited as a closure: its environment ID must match the
selected environment, its termination mode must agree with evaluator authority,
its objective/operator context must reach TaskSpec, and every required model
action must have a registered protocol. Dead declaration fields are release-gate
failures.

## Exit gate

Phase 5 is `passed` only when multiple adapter fixtures compile to the same
TaskSpec contract, evaluator response mappings are tested, unknown tasks remain
portable, and the clean-commit release regression passes.
