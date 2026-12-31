# Competition Harness

Status: implemented.  
Authority: `docs/design/runtime-v3-authoritative-design.md`, Phase 3 blueprint P3.7 and this document.

## Declarative task

A competition manifest declares:

- challenge ID;
- prompt;
- optional target;
- a local headless challenge template containing the normal TaskAdapterSpec and
  official evaluator authority;
- local attachment paths;
- optional declared root `execution` (`preset_id`, `role`; defaults `main` and
  `main_agent`);
- optional `max_steps` / `wall_time_seconds` and finite budget ceilings
  (`max_cost_usd`, `max_uncached_tokens`, `max_total_tokens`, `max_tool_calls`);
- solution extraction mode.

It does not contain benchmark branches, fixed tools or solve stages. Unknown
fields fail validation. Attachment paths must resolve inside the task directory
and may not escape through absolute paths or `..`.

## Execution

`CompetitionHarness`:

1. reads and validates the competition task;
2. validates the declared Preset/Role against the versioned Harness registry and
   compiles the task with `target_context=competition` and
   `continuity_mode=single_run`;
3. patches the prompt/target/attachments and competition scope metadata into a
   hydrated `HeadlessChallenge`;
4. copies attachments into durable staging and seeds the isolated session
   workspace;
5. submits through `ChallengeSessionManager` and therefore the same
   HeadlessRunner/AgentKernel;
6. freezes the effective headless limits into the Run execution-budget manifest;
   the shared ledger enforces run-level cost/token/tool ceilings across root,
   delegated agents, Judge and Verifier calls before provider invocation;
7. waits for one truthful terminal or paused session;
8. extracts the answer from official evaluator acceptance, model submission or a
   bounded regex when explicitly configured;
9. writes `competition_bundle.json` and returns exit code, database/result/
   report/bundle paths, artifacts and attachments.

Official benchmark/CTF success still comes only from the evaluator contract. A
regex or model answer cannot turn a rejected official submission into accepted.

Provider transport errors are normalized with retryable/fatal classification and
optional Retry-After metadata. Campaigns share a circuit breaker per
provider/model: transient 429/5xx/timeout failures pause new launches, back off
and probe once before restoring concurrency, while 401/402/403 fail immediately.
A non-retryable error must not be retried by the model adapter, Kernel or lower
client layer. A positive Retry-After is a platform pause signal, not permission
to retry inside the same process turn: the structured failure returns to the
Campaign circuit, which waits for that delay before the single half-open probe.
Every provider circuit also has a finite consecutive-outage ceiling; reaching it
turns the circuit fatal and remaining tasks for that provider finish honestly as
`failed/provider_failed` rather than waiting forever.

Judge and Verifier provider failures are provider failures, not ordinary
inconclusive verification. They preserve provider/model, retryability, status
and Retry-After details and reach the same Kernel `provider_failed` and Campaign
circuit path. Non-provider Judge/Verifier errors may still degrade
conservatively. Each real provider call starts with an empty previous-usage
slot so retries never bill an earlier successful call twice. If a successful
provider response omits usage, the platform records the conservative planned
invocation projection with `usage_estimated=true`; reported and estimated calls
remain separately visible in the execution-budget snapshot.

A recoverable failure keeps the same Session, Run, budget, event history and
workspace. An operator benchmark brief may be compiled through `competition
--brief` into the same declarative suite/task/challenge contracts only after
strict field/path/scope validation; the compiler cannot execute brief content
or bypass this Harness.

Every competition task is its own isolated ChallengeSession and Run. Its budget
does not consume or block another task's budget; an unfinished task is stopped by
its own step, wall-time and finite budget ceilings before its session exits.
Callers that orchestrate multiple tasks must keep the campaign-level total at
least the sum of the per-task ceilings when they require every task to retain
its declared allowance.

The same Run uses session-local SQLite memory. Competition execution gets
private AgentInstance working memory while cross-run WorkSession/Project memory
remains disabled by default. Root and delegated child AgentInstances write to
the same Run event stream and expose bounded receipts, evidence and artifact
references; only the root may submit the official solution.

## Official feedback and result bundle

Evaluator accepted/pending/rejected/unknown/unreachable attempts are canonical
`evaluator.feedback` events and Observations. The latest attempt is projected to
the next model Context as status/message/opaque submission id/score. Rejected and
unknown feedback allow revision; `pending` pauses the resumable ChallengeSession;
accepted with complete progress is the only official success. Recovery with an unknown evaluator
submission outcome pauses instead of replaying the submission blindly.

Only a response inside the declared accepted HTTP statuses and status mapping
may be recorded as an official rejection. Transport failures, 5xx/503, auth
errors and invalid control-state responses are `unreachable` or `unknown`, never
`rejected`. An optional declarative `reconcile` list query is consulted after
ambiguous, duplicate or incomplete responses; a newly observed official
completion/progress may resolve the attempt to accepted, while duplicate
completion reconciliation records `was_duplicate=true` in receipt fields.

For multi-flag or count-based official evaluators, the feedback event also
carries a structured receipt with disposition, completion, declared counts and
only explicitly mapped scalar fields. An accepted partial submission produces a
canonical evaluator evidence/Finding with its verified flag but does not
terminate the Run. Duplicate accepted submissions are recorded as duplicate
without inventing a second Finding or guessing completion when the error response
has no counts. Only accepted and complete can produce `evaluator_accepted`.

Confirmed flags/answers are exposed through the canonical Finding's
`verified_result`; UI cards and bilingual reports consume that projection instead
of hashes, raw terminal text or model-authored report prose. Candidate and
rejected values remain outside verified-result projections.

Every finalized or paused session writes a typed
`netsec.runtime_v3_competition_bundle/1` JSON file at
`<session-root>/competition_bundle.json`. It contains:

- challenge/session/Run identity, task type, adapter, target and relative
  attachment names;
- session/Run status, terminal reason, extraction mode, bounded answer and
  top-level accepted flag;
- latest official verdict and bounded evaluator attempt history, including each
  attempt's structured receipt (disposition, completion, counts, explicitly
  mapped scalar fields and accepted answer only when officially confirmed) and
  the verdict's deduplicated confirmed results;
- frozen Preset/Role/TargetContext/ContinuityMode/adapter/effective-profile hash;
- root/child AgentInstance provenance, role/preset/status/terminal reason;
- bounded trace metrics (turns, observations, evidence, capability/model calls,
  token/cache/cost counters, contract failures, report status/revision);
- retained database/result/report/workspace/artifact paths.

The bundle excludes secrets, provider headers, raw TaskSpec metadata, full
transcripts, raw tool output and raw submission bodies. It is a projection of
existing Run/session authorities, never a new Judge or success authority.

## CLI

```sh
netsec competition \
  --task competition.yaml \
  --sessions-dir runtime-v3-competition-sessions \
  --session-id optional-id
```

The command emits a `netsec.runtime_v3_competition_result/1` JSON object and uses
the session exit code. `--resume --session-id <id>` resumes a paused session or
materializes the result bundle of an already terminal session without rerunning
it.

Multiple independent tasks can be run with a campaign manifest:

```sh
netsec competition \
  --campaign campaign.yaml \
  --sessions-dir runtime-v3-competition-sessions
```

The campaign manifest declares `campaign_id`, `max_parallel`, an optional
campaign-wide `wall_time_seconds`, aggregate `limits`, optional
`default_task_limits`, `time_slice_seconds`, `pending_retry_seconds`, an optional
model `scheduler`, and one or more task-relative entries. Each entry is
staged as its own deterministic `ChallengeSession`; sessions have isolated
workspace, SQLite, artifacts and Run budgets. By default, when aggregate
cost/token/tool ceilings are present, preflight requires every task to have a
finite effective cap and rejects a campaign whose total is below the sum of
those per-task caps. One task's timeout, budget exhaustion or failure is
recorded in its own entry and does not prevent other entries from running. A
persisted campaign result is written beside the session directories.

## Catalog-driven benchmark suite

A benchmark suite is a declarative composition over the same
`CompetitionHarness`, `ChallengeSessionManager` and campaign scheduler. It is
not a second Kernel or workflow engine. Its manifest declares:

- a bounded challenge catalog source: one local JSON/YAML file or one HTTP JSON
  endpoint, explicit item/identity/description/field paths, and optional
  bounded HTTP retries;
- a base competition task template and prompt template;
- first-match routing rules over catalog identity/title/description or mapped
  scalar fields, selecting `preset_id`, `role` and domain `task_type`;
- an optional bounded model planner that may select only operator-declared route
  IDs from bounded catalog descriptions; invalid or unavailable decisions fall
  back per item to deterministic rules and the model can never widen authority;
- the normal campaign policy (parallelism, fair-wave timing, aggregate limits,
  optional adaptive shared budget and optional model director);
- optional post-run catalog reconciliation and an idempotent HTTP close action.
- optional typed HTTP preflight checks that run before catalog access, target
  start or any Session creation and therefore consume no task budget.

The suite harness performs this deterministic sequence before any session
starts:

1. validates the manifest, safe relative template paths, template attachments,
   routing regexes and every routed Preset/Role/task-type combination against
   the versioned Harness registry, and rejects capability pack ids absent from
   the installed Pack registry before catalog expansion;
2. executes every declared preflight with bounded retries and validates its
   exact HTTP status and optional JSON path/value; any failure stops before
   catalog access, Session creation or task budget consumption;
3. reads the catalog into a bounded, secret-free snapshot containing only the
   explicitly configured identity, title, description and mapped fields;
4. derives one safe campaign entry ID per challenge and renders one isolated
   competition task plus one generated challenge template containing the routed
   Role, prompt and union of template, route and domain-surface capability packs;
5. persists the snapshot, generated manifests and the composed campaign under
   the session root so resume uses the same challenge plan;
6. runs the composed campaign through `CompetitionCampaignHarness` with
   `max_parallel` bounded by the operator policy.

When model routing is enabled, it runs once after catalog decoding and before
input generation. It sees only declared routes and bounded catalog projections,
and its actual token/cost usage is debited from the suite aggregate ceilings
before the campaign manifest is composed. Unknown, duplicate or omitted
assignments fall back per challenge; planner failure never cancels otherwise
valid deterministic routing. A secret-free `role-plan.json` records each
assignment source and bounded planning usage.

Every catalog item therefore becomes its own isolated WorkSession/Run and can
run under a specialist Role without another challenge's context, target state
or budget consuming its execution slot. Existing campaign ordering, time
slices, aggregate ceilings, adaptive shared allocation and model-director
boundaries apply unchanged. Delegation inside each challenge remains
model-owned and bounded by the frozen Role profile.

Environment placeholders (`${ENV:NAME}`) are resolved only at HTTP call time
for catalog/close URLs and headers, using the task-level `secret_env` mapping
first and process environment only as fallback. Secrets are not copied into
`os.environ`; resolved values, headers, credentials and
unmapped catalog fields never enter generated manifests, snapshots, campaign
results or suite results. A missing catalog/close credential or invalid route
fails before any session starts; evaluator placeholders fail at that task's
execution preflight before any external submission is attempted.

The operator brief compiler is a general declarative adapter, not a benchmark
special case. Catalog, start, stop, submit and preflight requests may declare
their HTTP method, query or JSON body and multiple headers; credential-bearing
header values use `${ENV:NAME}` placeholders and unresolved values fail closed.
A brief may explicitly omit external target lifecycle for repository, artifact
or answer-only evaluations. High-confidence credentials in the brief itself are
rejected before model extraction or disk copy. Provider documents retain safe
portable transport settings including pricing, headers and backend, and a cost
ceiling with an unpriced unknown model fails before any Session. The CLI and
control-plane product entry must use this same compiler and suite harness.

The control-plane product API exposes the same entry as
`POST /runtime-v3/benchmark-briefs` and `GET /runtime-v3/benchmark-briefs/{job_id}`;
the Web console offers the corresponding SP upload in the professional task
surface. The product service resolves the configured model provider and named
credentials from the control-plane secret boundary, never writes resolved
values into the job directory, invokes the portable CLI through a subprocess
boundary, and can launch the compiled suite detached while publication keeps
projects, sessions and reports visible in the same RuntimeHome.

When the operator brief documents a hint endpoint, the compiler emits the
optional `benchmark.hint` platform capability. The model may call it with no
arguments; the platform resolves credentials, substitutes the current challenge
id, enforces `max_hints`, and returns bounded hint text as an Observation. The
model never receives the hint endpoint credentials and cannot call the endpoint
through shell or HTTP tools.

Hint semantics are provider-neutral HTTP semantics: a configured response field
whose value is `null` is an honest empty hint, while 404/409/422 refusals are
non-retryable platform errors and transient 429/5xx transport failures remain
retryable. Hint use may reduce score; the capability description and task
prompt must say so. Catalog maximum-score fields such as `total_score` map only
to `max_score_field`; `score_field` stays empty unless the brief explicitly
documents a cumulative obtained-score field. A control-plane execute job passes
both the resolved provider credential names and the compiled benchmark env
names to the child CLI, never writing values to disk.

Runtime completion and official benchmark completion are separate facts.
Runtime `accepted`/session status comes from the normal competition result;
official completion, flag counts and score come only from optional post-run
catalog reconciliation and only when the manifest names their field paths.
Missing external fields remain unknown and are never inferred from a model
answer. `netsec competition --benchmark suite.yaml` emits a
`netsec.runtime_v3_benchmark_suite_result/1` document with per-challenge Role,
session/Run identity, runtime status, bounded answer, confirmed official results,
evaluator disposition/completion, configured official fields and cleanup status.

When configured, the idempotent close hook runs after a task is permanently
finalized by the campaign and once for already-terminal recovered tasks. It
uses the same environment-resolved headers as the catalog, cannot expand target
scope, and records failure without changing the task's truthful runtime or
official outcome.

## External managed target lifecycle

A challenge may declare `external_target_lifecycle` when an external platform
owns the remote challenge instance. The declaration is generic provider
composition, not a benchmark branch: `control_scope` authorizes only platform
status/start/stop requests; `target_scope_targets` authorizes only the target
network exposed to the model; evaluator and submission scope remain separate.
Control URLs, headers, resolved credentials and body templates are resolved
inside the platform boundary and never enter generated manifests, Run state,
Observations, `target-state.json` or model tool environments.

The contract declares status/list mapping and value sets, `start` and `stop`
requests, separate `idempotent` booleans for start/stop, bounded retry/readiness
settings and an optional `reset` policy. A request that times out or returns a
retryable HTTP status is reconciled before any retry. Idempotent operations may
then be retried within the declared bound; a non-idempotent operation is retried
only after authoritative status confirms the prior target inactive. An accepted
start is not ready until status confirms the matching key, ready state and
in-scope endpoints. An accepted stop is verified only after status confirms
inactive state; a stop response alone is insufficient proof. Invalid status,
duplicate entries for one target key, missing credentials, scope mismatch and
ambiguous state fail closed. A missing state file is never reinterpreted as a
fresh generation during resume: durable disposition events set a generation
floor, and the platform must both have verified disposal and still observe the
old target inactive before starting `floor + 1`.

The platform writes non-secret lifecycle state to
`state/<run_id>.external-target.json` and the current generation/state/ready
endpoints to the task workspace `target-state.json`. It records
`target.provisioned` before the model starts and `target.disposed` on terminal or
reset cleanup. A failed disposal downgrades a successful Run to
`partial/cleanup_unverified`. Generation advances only after verified disposal;
resume may reuse only the same ready generation and exact endpoint set, and
fails closed when an external platform unexpectedly reports ready after a
stopped state, reports changed endpoints, or lacks a verified disposal event.

When a reset policy is declared, the root Agent receives the platform-owned
`target.lifecycle.reset` capability with an empty argument schema. Child
delegated Agents do not receive it. The platform must verify current-generation
disposal, start and verify the next generation, clear old endpoints and append
paired `target.disposed`/`target.provisioned` events before returning a
`target_reset` Observation containing the verified generation and endpoints.
While the lifecycle is not ready, only local read-only capabilities that do not
touch the target remain callable. Runtime-visible network arguments that directly
reference an endpoint retired by an earlier generation are rejected. Explicit
IP destinations inside the authorized target network are also rejected unless
they belong to the current generation or an operator-declared
`allowed_auxiliary_endpoints` infrastructure exception. Delegated
Observations produced while the lifecycle is ready carry
`target_generation` in their payload so later evidence can be grouped without
silently rebinding old provenance.

This lifecycle layer does not guess that a target is damaged from ordinary
failed exploit attempts; the model may request reset from observed evidence and
the platform owns the actual transition and proof. It also does not claim to
parse arbitrary obfuscated shell semantics. Real endpoint invalidation remains
grounded in the platform stop, the external resource lifecycle and authorized
target scope. Missing reset declarations remain unsupported rather than falling
back to model-authored lifecycle calls.

## Shared pool and bounded continuation

A campaign may explicitly declare `budget_policy` to use one aggregate pool
instead of static reservations. This is an opt-in policy; omitting it preserves
the static preflight rule above. The pool policy does not change Scope, model,
permissions, capability packs, execution environment or terminal authority.

- `mode` is `adaptive_shared`.
- `max_continuations_per_task` bounds the number of grants to one task.
- `continuation_fraction` sets each grant relative to the task's declared cap
  (or its initial fair allocation when no declared cap is finite).
- `max_task_multiplier` caps the final allocation relative to that same
  reference, so repeated grants cannot create an unbounded task.
- `min_progress_gain` is the minimum increase in durable progress score since
  the previous grant required before another grant is considered.

The platform computes deterministic max-min fair initial allocations for every
aggregate limit after reserving the bounded scheduler budget. A task's Run
freezes that allocation as its effective ceiling. Actual usage remains durable
on the same Run ledger. Unused allocation released by a completed task is the
only source of additional allocation; unstarted tasks keep their initial fair
reserve and cannot be starved by an already-running task.

When a task ends `partial / budget_exhausted`, it is eligible for one bounded
extension only when its authored progress score increased by at least
`min_progress_gain` since its previous allocation, it has not reached
`max_continuations_per_task`, the requested next ceiling remains under
`max_task_multiplier`, and the aggregate pool can fund the extension without
breaking the campaign ceiling or reserved scheduler budget. An eligible task
waits while other unfinished tasks consume their allocation; tasks that finish
below their ceiling release the difference. Ineligible, stalled, exhausted or
unfunded tasks remain truthful terminal partial results.

The model campaign director may rank currently ready tasks and eligible
continuation candidates using the same bounded summaries. It cannot set a
budget, approve an extension, expand a cap or override the platform pool. The
platform applies grants in the validated order, injects the new finite ceilings
through the existing operator budget-extension contract, and resumes the same
`ChallengeSession` and `run_id`. Source staging, workspace, SQLite events,
evidence, evaluator history and artifacts are preserved across that
continuation; previous usage is hydrated from the event stream rather than
reset.

### Verified progress budget mode

`budget_policy.mode: verified_progress` is the V3.1.3 opt-in policy. It keeps
the same max-min first-round allocation, aggregate ceilings, bounded
continuations and operator budget-extension authority, but derives eligibility
from durable events since the last continuation baseline:

- distinct official confirmed results have the strongest positive signal;
  accepted evidence-bound verdicts and accepted evaluator feedback contribute
  weaker capped signals. Evidence activity is deduplicated by target, kind and
  artifact content/summary fingerprint and is reported for audit only; claims
  and artifacts contribute zero. Repeated observations, duplicate results and
  duplicate feedback contribute zero, while repeated failures/rejections have
  a bounded negative signal;
- a task is eligible only when `verified_gain >= min_progress_gain`, the signal
  source is available, the single-task multiplier has room and the aggregate
  pool has funds after preserving fair reservations;
- priority is the declared verified gain divided by normalized resource cost,
  multiplied by a bounded Beta(1, 1) productive-slice posterior. The platform,
  not the model director, orders continuation grants by this index;
- continuation increments are based on each task's initial fair allocation
  (`max_task_multiplier` is applied to that fair share), never on the larger
  declared task ceiling. The director may influence ordering, but its weight
  never enlarges a grant; a positive `min_expected_value_per_cost` gates
  automatic continuation when `verified_progress` is enabled;
- event cursors, cumulative verified gain, continuation baselines, posterior
  counts and usage baselines are written atomically to a secret-free
  `*.progress-state.json`; resume reads the same state and never resells old
  events as new progress;
- an invalid state file or unreadable event store fails closed for automatic
  continuation while preserving ordinary execution and operator extension.

The scheduler summary may expose these bounded signals to the model director,
but the director may only choose fair-wave order and shared slice duration. It
cannot grant, increase or manufacture progress or budget fields.

Every grant is recorded in the campaign result with entry ID, sequence,
progress gain, previous and effective finite ceilings, and the bounded pool
state. Continuation is unavailable for a task whose wall deadline has expired,
whose target disposal cannot be verified when the target is ephemeral, or
whose prior outcome is any reason other than `budget_exhausted`.

The scheduler dispatches in rounds with at most `max_parallel` active tasks.
Each slice requests a cooperative pause at the next safe checkpoint and requeues
an unfinished paused task at the tail, so every task receives an initial slice
before a hard task retries. Slice expiry is not a failure and does not discard a
solvable task. Only a terminal budget/deadline/failure condition removes it.
Pause time caused by a scheduler slice is added back to the task's active wall
budget on resume; the campaign-wide wall deadline remains absolute. A task that
pauses outside the slice timer (for example `evaluator_pending`) is likewise
marked for pause compensation and retried after `pending_retry_seconds` while
campaign time remains. A hard wall kill remains the final bound for a provider
or tool call that does not reach a safe pause checkpoint.

The scheduler is agent-aware rather than operator-micro-managed. Every
unfinished task receives one slice per fair wave; after a wave, next-wave order
is informed by durable progress signals produced by the Agent itself (evidence
binding, artifact creation, claims, verdicts, evaluator feedback, with
penalties for rejected actions and failed tools). Without a `scheduler` block,
the deterministic `evidence_progress_round_robin` policy applies and makes no
additional model calls.

When `scheduler.mode=model` is declared, an optional campaign director outside
`AgentKernel` receives only bounded task summaries (opaque entry ID, attempts,
active time, progress counters, last status/evaluator state and finite task
limits). It does not receive raw prompts, model outputs, submissions, hidden
answers or secrets. It returns a typed JSON order for the next fair wave and one
shared slice duration. The provider defaults to the first OpenAI-compatible
task provider; `provider_from_task` selects another task provider and `model`
may override only the scheduler model. The director never changes task scope,
permissions, capability packs, model routes, execution environment, budgets or
terminal authority.

The platform canonicalizes every director decision: unknown or duplicate IDs
are rejected, every eligible unfinished task is appended if omitted, and the
slice is clamped to `[min_time_slice_seconds, effective fair slice]`. Invalid
JSON, provider errors, exhausted scheduler budget or an unavailable director
fall back to the deterministic progress order without failing the campaign.
On large campaigns the director may return only a prioritized prefix; the
platform appends the remaining eligible tasks deterministically.
Every wave decision, including fallback reason and usage, is appended to
`<sessions-dir>/<campaign_id>.scheduler-decisions.jsonl` and summarized in the
campaign result. No hidden expected answer, benchmark name or target-specific
heuristic participates in ordering.

The director has its own finite decision/token budget. `max_decisions` defaults
to 8 and also bounds malformed attempts. `max_total_tokens`,
`max_uncached_tokens` and `max_cost_usd` may be explicit; otherwise token
reserve is derived conservatively and cost reserve is derived from reviewed or
explicit provider pricing whenever the campaign carries an aggregate cost cap.
An unpriced model cannot participate under a cost ceiling. In the default
static mode, aggregate campaign limits require the per-task ceilings plus the
scheduler reserve to fit inside the campaign ceiling. Under
`budget_policy.mode=adaptive_shared`, the same scheduler reserve is reserved
first and the remaining pool is allocated by the fair-pool contract above.
When a campaign-wide wall deadline is present, slice size is automatically
capped so every task can receive a first turn whenever the deadline permits it.

## Persistence and recovery

The hydrated challenge and staged attachments are durable inputs. The session
manifest persists the absolute wall deadline, workspace seed mappings and
lifecycle state, so restart recovery can reattach to the same Run without
reading model memory or a target-specific solve plan. A paused/interrupted
session keeps its staging directory and workspace; resume seeds only missing
files and never overwrites existing content.
Secrets remain referenced by the challenge secret source and are never written
into the competition result.

After a session reaches a terminal state, the result bundle is written. The
temporary `.competition/<challenge>/attachments` stage is removed only for
final terminal outcomes. A `partial / budget_exhausted` session retains its
hydrated challenge stage and workspace while it is eligible for a bounded
continuation; after a denied or final continuation the normal terminal cleanup
runs. The original task attachments, session database, result bundle and
retained session artifacts remain the durable data.

## Verification

Tests cover:

- prompt and target projection;
- attachment discovery, staging and workspace seeding;
- Preset/Role/task-type/competition binding, limit overrides and regex validation;
- multi-Role delegation golden trace with rejected -> accepted revision;
- pending evaluator session restart/resume without overwriting workspace or
  losing the persisted wall deadline;
- official evaluator accepted result with exact model answer;
- regex extraction;
- end-to-end CLI execution and idempotent terminal `--resume` bundle recovery;
- attachment traversal/missing-file rejection;
- typed result bundle provenance/truthfulness and secret exclusion;
- SQLite/result/report/artifact collection through the normal session lifecycle.
- adaptive shared-pool allocation, scheduler-reserve subtraction, fair
  unstarted-task reservation, monotonic bounded continuations, progress-gated
  renewal, stalled-task denial, same-Run event/usage preservation and truthful
  exhaustion when the pool cannot fund another grant;
- model-director ranking of continuation candidates without authority to set or
  expand budgets, plus deterministic fallback when the director is unavailable.
