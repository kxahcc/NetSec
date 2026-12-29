# H5.1 Competition Headless Runtime Design

Status: **Current design**. Implementation state, commits and verification evidence are recorded only in the roadmap and audit ledger.

## 1. Purpose and non-goals

H5.1 turns the existing headless challenge runner into a complete competition
composition of the same Runtime V3 Agent Kernel:

```text
competition manifest
  -> isolated ChallengeSession
  -> Root AgentInstance (declarative Preset x Role x competition)
  -> normal AgentKernel loop and bounded delegation
  -> official submit_solution / Evaluator contract
  -> accepted | pending | rejected | unknown feedback
  -> revision until accepted or truthful terminal outcome
  -> immutable result bundle
```

This is not a new solver workflow. There are no stage names, benchmark-name
branches, fixed tool sequences, benchmark-specific prompts, or evaluator logic
inside `AgentKernel`. Competition behavior is composed from existing Runtime V3
contracts: `TaskAdapterSpec`, `AgentProfileSpec`, `AgentInstance`, `Delegation`,
`MemoryPort`, `AdapterEvaluator`, `OutcomeContract`, event store, report and
view model.

## 2. Declarative inputs

`CompetitionTaskSpec` remains the external task manifest. It declares:

- `challenge_id`, prompt, optional target and safe relative attachments;
- a referenced `challenge_file` containing the normal `TaskAdapterSpec`
  (environment, capability packs, outcome/evaluator authority, provider and
  hard limits);
- optional competition overrides for `max_steps` and `wall_time_seconds`;
- optional `execution` selection:
  - `preset_id` defaults to `main`;
  - `role` defaults to `main_agent`; any other value is resolved through the
    versioned Role catalog;
- extraction mode (`official_evaluator`, `model_answer`, or bounded `regex`).

The runner always binds the hydrated task to:

```text
target_context   = competition
continuity_mode  = single_run
adapter_id       = challenge adapter
```

Preset and Role are catalog data, not enums hard-coded in the competition
runner. A selected Preset must allow `competition` and `single_run`; a selected
Role must resolve in the requested Preset and match the task type. Invalid
combinations fail before a session workspace or database is created.

## 3. Execution composition

`HeadlessRunner` accepts an optional `ExecutionSelection` and applies it through
`RuntimeV3HarnessRegistry.apply_task`. The competition harness hydrates the
selection from the manifest. Legacy headless challenge files without a
selection retain their prior behavior; competition tasks never run with an
implicit `lab/general` profile.

The root task receives metadata for competition isolation:

```text
competition = true
competition_challenge_id = <challenge_id>
target_context = competition
work_session_id = <ChallengeSession id>
```

The same kernel, context builder and event store are used. The runner creates a
session-local SQLite `MemoryPort` and passes it to both the root kernel and the
in-process delegation port. Competition tasks therefore have private same-run
working memory but no WorkSession/Project cross-run recall or promotion unless
the existing explicit operator opt-in is present. Raw evaluator/submission
content remains excluded by the H4.2 memory policy.

Delegation is not simulated by the competition adapter. `InProcessDelegationPort`
resolves child Preset/Role/AgentInstance from the parent profile, writes child
events into the parent Run stream, enforces role and budget policy, preserves
parent/child cancellation, and returns bounded structured receipts and evidence
references. The official `submit_solution` action remains root-only.

## 4. Official evaluator feedback loop

Official authority comes only from the `TaskAdapterSpec.evaluator` contract and
the platform `EvaluatorPort`:

- the root may call `submit_solution` only when allowed by the outcome contract;
- cleanup debt blocks submission through the normal termination evaluator;
- the evaluator produces `accepted`, `pending`, `rejected`, `unknown`, or
  `unreachable`;
- every attempt emits a canonical `evaluator.feedback` event and a normal
  Observation;
- `ModelVisibleContext.latest_evaluator_feedback` contains only status, bounded
  redacted message, opaque submission id and score; internal observation,
  artifact and event handles do not enter model context;
- rejected/unknown/unreachable feedback returns to the next model decision so
  the model may revise its own solution;
- pending pauses the bounded Run through the normal evaluator-pending state;
- accepted alone permits `RunStatus.SUCCEEDED` with
  `TerminationReason.EVALUATOR_ACCEPTED`;
- if a process dies between the durable pending submission marker and evaluator
  result, recovery records `unknown` and pauses rather than replaying a
  side-effecting submission blindly.

## 5. ChallengeSession lifecycle and deadlines

ChallengeSession adds an explicit non-terminal `paused` state:

```text
queued -> running -> paused -> queued -> running -> terminal
                    +-> succeeded | partial | failed | cancelled
```

Rules:

- `paused` is resumable and is not treated as a terminal `partial`;
- a paused session retains its database, artifacts, workspace and hydrated
  challenge stage until explicit resume or cancellation;
- resuming uses the normal `AgentKernel` event/checkpoint recovery path with
  `resume=true`; observations, pending evaluator feedback, evidence, tool state,
  report revision and memory scope are not reconstructed from chat prose;
- workspace seeds are copied into an initial workspace, but resume never
  overwrites files already present in the session workspace;
- a persisted absolute wall deadline is written to `session.json` when the
  session is created and is preserved across pauses and restarts. Resume receives
  only the remaining time; if the deadline has already elapsed the session fails
  truthfully without starting another model call;
- production execution remains a killable child process. A blocked provider or
  tool cannot outlive the remaining wall deadline;
- `cancelling` is still finalized as `cancelled` on restart and is never rerun;
- recovery of `queued`/`running` passes `resume=true` to the subprocess so an
  interrupted Run reattaches to its own SQLite state cursor instead of starting
  a second fresh run;
- terminal sessions are not rerun. A successful competition resume may only
  re-materialize its deterministic result bundle from durable state.

## 6. Competition result bundle

After a session reaches any truthful state (including paused), the competition
harness writes `competition_bundle.json` atomically under the isolated session
root. The bundle is a projection of existing Run/session truth; it is not a new
authority.

Schema: `netsec.runtime_v3_competition_bundle/1`.

Top-level fields:

- challenge, session and Run identity;
- task type, adapter id, target and ordered attachment names (relative names,
  never host paths or bytes);
- session status, Run status and terminal reason;
- `accepted`, extraction mode and the final extracted answer/flag/solution;
- latest `official_verdict` (status, bounded message, opaque submission id,
  score, accepted flag, attempt count);
- bounded `evaluator_attempts` in event order;
- frozen `selection` (Preset, Role, TargetContext, ContinuityMode, adapter,
  effective profile hash);
- root and child `agent_instances` with parent id, Role/Preset, effective hash,
  status and terminal reason;
- trace summary (turns, observations, evidence, capability calls, model calls,
  prompt/cached/completion tokens, cache-hit rate, estimated cost, contract
  failures, duplicate actions, report status and revision);
- durable database/result/report/workspace references and retained artifact
  paths.

Bundle content is bounded and deliberately excludes secrets, provider headers,
raw `TaskSpec` metadata, full transcript history, raw tool output and raw
submission bodies. Official feedback messages are already redacted by the
ViewProjector and are bounded again. A missing optional historical view does not
turn a rejected/unreachable Run into success; the bundle preserves the truthful
session error/status.

## 7. Isolation, retention and failure behavior

- Each session owns its own SQLite event store, memory database, artifacts and
  workspace; two sessions may use the same challenge/run id without sharing
  state.
- Attachment traversal, absolute paths and duplicates are rejected before
  execution. Staged copies use normalized relative paths.
- Competition staging is removed only after terminal finalization and successful
  bundle persistence. A paused or interrupted session keeps its stage so restart
  recovery can reload the hydrated challenge and seed mapping.
- Secret values remain in the provider/secret-env boundary and never enter the
  task manifest, model context, session manifest, report or result bundle.
- Deadline expiry, provider failure, infrastructure failure and invalid
  configuration keep distinct truthful statuses/exit codes.

## 8. Module boundaries

- `headless.py`: challenge schema, execution selection, single-Run launcher,
  control files and resumable event restore.
- `headless_providers.py`: scripted/plugin/OpenAI-compatible provider bundle,
  model/evaluator adapters, tool runtime, delegation and memory composition.
- `challenge_process_runner.py`: killable child-process launch, remaining
  wall-time enforcement and normalized result parsing.
- `challenge_session.py`: session identity, isolation, bounded scheduling,
  deadline retention, pause/resume/cancel/restart and terminal cleanup. It owns
  no solving logic.
- `competition.py`: manifest validation, attachment staging, execution
  hydration, session submission/resume and frozen bundle selection.
- `competition_campaign.py`: bounded multi-session scheduling, adaptive shared
  budget orchestration and permanent-finalization observer; no second Kernel.
- `competition_scheduler.py` and `competition_budget.py`: deterministic/model
  fair-wave ordering and the aggregate budget pool; neither may widen authority.
- `competition_results.py`: extraction schema/validation, bounded answer
  extraction, result DTO and bundle-to-result mapping.
- `competition_bundle.py`: typed result-bundle schema and deterministic
  projection/writing from session + Run state.
- `benchmark_catalog.py`: generic bounded local/HTTP catalog decoding,
  environment-resolved call-time headers and retry policy; no credential is
  persisted.
- `benchmark_campaign.py`: catalog-to-competition expansion, first-match Role
  routing, generated-input persistence, official-state reconciliation and
  optional idempotent target close. It owns no solving policy.
- `InProcessDelegationPort`, `AgentKernel`, `RuntimeV3ContextBuilder`,
  `SQLiteMemoryPort` and `AdapterEvaluator` remain the shared execution
  authorities; competition code does not duplicate them.

## 9. Challenge-level benchmark suites

H5.1 also composes a declarative catalog of challenges into the existing
campaign harness without changing the Kernel or the competition task contract:

- a suite manifest names a local or HTTP JSON catalog, a base competition task
  template, a prompt template and optional routed specialist policies;
- each catalog item becomes one safe campaign entry with its own isolated
  `ChallengeSession`, `Run`, workspace, SQLite state, budget and optional Web
  WorkSession publication;
- first-match routing rules over catalog fields choose `preset_id`, `role` and
  `task_type`; routed profiles are validated against the versioned registry
  before any session starts, and the generated challenge receives the union of
  template, route and domain-surface capability packs;
- an optional bounded model planner may choose only operator-declared route IDs
  for opaque challenge identifiers; it sees bounded catalog projections, cannot
  alter authority, falls back per item on invalid output, and debits actual
  usage from suite aggregate limits before campaign composition;
- the normal campaign policy remains the only owner of parallelism, fair-wave
  scheduling, aggregate limits, adaptive shared budget and optional model
  direction;
- an optional catalog refresh records only configured official completion,
  score and flag-count fields; runtime completion is never relabelled as
  official acceptance when those fields are absent;
- an optional idempotent close endpoint may reconcile target resources after a
  challenge task is permanently finalized.

The suite layer is a composition and projection boundary. It does not parse
benchmark prompts, select tools, alter Judge/Evaluator authority, invent solve
stages or contain benchmark-specific branches in core Runtime code. Catalog
snapshots are secret-free and generated inputs remain under the session root so
resume is deterministic.

## 10. Required verification

The H5.1 gate requires deterministic offline tests covering:

1. multi-Role competition golden trace: `main_agent` starts under
   `competition`, delegates at least two specialist Roles, receives structured
   receipts and submits through the official evaluator;
2. fake evaluator sequence `rejected -> accepted` proving the rejected feedback
   reaches the next root model context and drives a revised accepted submission;
3. fake evaluator `pending -> accepted` proving pending creates a non-terminal
   paused session, survives manager/process reconstruction, resumes from the same
   Run state without overwriting workspace data, and then succeeds;
4. manifest validation for Preset/Role/TaskType/TargetContext, attachment
   traversal, invalid regex and bounded limit overrides;
5. result bundle truthfulness for accepted, pending, rejected and failure
   outcomes, including evaluator attempts, agent-instance provenance and no
   secret material;
6. persisted wall deadline is not reset across resume;
7. existing challenge-session hard-kill, cancellation, isolation and retention
   regressions remain green.
8. catalog-driven suite expansion creates one isolated role-routed session per
   item, rejects invalid routing before execution, preserves configured
   parallelism/shared-budget behavior, separates runtime from official status,
   records idempotent cleanup, and keeps resolved credentials out of snapshots
   and results.

Live competitions remain outside R1. Offline acceptance must pass before any
real evaluator/target run is used for integration debugging.
