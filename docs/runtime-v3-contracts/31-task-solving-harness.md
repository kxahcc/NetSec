# Task-Solving Harness Contract

Status: active contract for V3.2.1 Planner–Dispatcher–Worker execution.
Authority: [Runtime V3 design](../design/runtime-v3-authoritative-design.md),
[V3.2 blueprint](../design/v3.2-task-solving-harness-blueprint.md), and this document.

This contract freezes the V3.2.0 task-board, intent/lease, target-concurrency,
fact-trust, budget, pilot-gate, and compatibility decisions. Later V3.2 phases
add chain rules, Tool RAG, proof search, and calibrated scheduling only through
additive contracts; they must not weaken the invariants here.

## 1. TaskBoard ownership and single source of truth

The durable Run event stream remains the execution truth. The evidence ledger,
proof graph, Judge, and official Evaluator remain the authority for evidence,
claims, verdicts, findings, and completion.

TaskBoard is the planning/execution graph for one Run. It owns only:

- `Goal` and immutable constraints;
- `Fact` records and their trust levels;
- `Intent` records and intent dependency edges;
- `Hint` records;
- `Lease` operational state;
- bounded `WorkerTrace` summaries and evidence pointers.

TaskBoard must not duplicate raw evidence, claim bodies, verdicts, findings,
official scores, target control state, or budget limits. Those are referenced
by stable IDs and owned by their existing stores.

All TaskBoard mutations go through `TaskBoardStore.apply(...)`. A mutation
validates the current state, updates normalized TaskBoard tables, and appends
the corresponding Run event(s) in the **same SQLite `BEGIN IMMEDIATE`
transaction**. There is no second outbox, independent task log, or eventual
consistency path. A failed validation or event append rolls back both tables
and events.

### 1.1 TaskBoard tables

The implementation uses idempotent additive tables in the same Runtime SQLite
database:

- `runtime_v3_task_goals`
- `runtime_v3_task_facts`
- `runtime_v3_task_intents`
- `runtime_v3_task_intent_edges`
- `runtime_v3_task_hints`
- `runtime_v3_task_leases`
- `runtime_v3_task_worker_traces`

Normalized rows carry `created_sequence`/`updated_sequence` and a row version
for optimistic checks. Projections are rebuildable from events; normalized
tables are not allowed to become an alternate truth that can contradict the
event stream.

### 1.2 Event and idempotency contract

TaskBoard events use the existing Run event table and a versioned payload
under `netsec.runtime_v3_task_board_event/1`. V3.2 adds the following event
types (or an equivalent additive enum revision):

- `task.goal_created`, `task.constraint_set`, `task.hint_added`
- `task.fact_observed`, `task.fact_derived`, `task.fact_negative`
- `task.intent_proposed`, `task.intent_leased`, `task.intent_yielded`
- `task.intent_negative`, `task.intent_failed`, `task.intent_cancelled`
- `task.lease_expired`, `task.lease_revoked`, `task.steer_queued`
- `task.worker_trace_recorded`

V3.2.0 resolves the additive enum allowance above with the following
audit/projection events without introducing another truth store:

- `task.fact_hypothesis` and `task.fact_finding_reference` keep Hypothesis
  distinct from ObservedFact/DerivedFact and keep a Finding entry as a reference
  to evidence/proof authority;
- `task.lease_recovery` anchors an idempotent restart/TTL recovery operation;
- `task.target_reconciled` records stale fact IDs and blocked intents after a
  verified target-generation change;
- `task.lease_reconciled` releases an orphaned reservation only after explicit
  reconciled usage is supplied.

Every mutation uses a deterministic idempotency key. Examples:

- `task-fact:{run_id}:{fact_id}`
- `task-intent:{run_id}:{intent_id}:{content_sha256}`
- `task-lease:{intent_id}:{attempt}:{worker_instance_id}`
- `task-trace:{intent_id}:{worker_instance_id}:{trace_sha256}`

Repeating the same key returns the existing event/result and does not create a
second row. A conflicting payload for the same key fails closed.

Lease heartbeats update only `heartbeat_at`/`expires_at` operational fields in
`runtime_v3_task_leases` and do not emit an event per heartbeat. Lease acquire,
release, expiry, and revocation are evented. Heartbeat updates remain inside
the same SQLite connection/transaction discipline.

`TaskBoardStore.snapshot(...)` is the deterministic read projection and
`TaskBoardStore.metrics(...)` projects bounded counts and active/unreconciled
budget reservations from that snapshot for later Web and A/B consumers.

## 2. Fact, evidence, and trust levels

TaskBoard facts have explicit trust levels:

| Level | Owner/meaning | May unlock a deterministic chain? |
| --- | --- | --- |
| `ObservedFact` | Platform-normalized from a real Observation; includes target, target generation, source capability, observation/evidence pointers, and fingerprint | Yes |
| `DerivedFact` | Deterministic result from ObservedFact/DerivedFact plus a versioned rule ID | Yes |
| `Hypothesis` | Model/Planner proposal; untrusted until validated | No |
| `NegativeFact` | Evidence-bound negative result with target/generation and reopen conditions | Only for suppression/reopen logic |
| `Finding` | Canonical evidence-bound result accepted through Judge/Evaluator rules | Only through the evidence/proof authority |

Fact fields include `fact_id`, `run_id`, `intent_id` (optional), `trust_level`,
`kind`, bounded summary, `target`, `target_generation`, `observation_id`,
`evidence_ids`, `artifact_refs`, `source_capability`, `rule_id`/`rule_version`
for derived facts, `fingerprint`, and timestamps.

The canonical fingerprint is SHA-256 over normalized non-secret JSON
containing `run_id`, `target`, `target_generation`, `kind`, normalized value,
`observation_id`, and sorted `evidence_ids`. Raw credentials and secret values
are never stored in facts; secrets remain references in the Secret Store.

Old-generation facts cannot unlock new intents. Target reset/disposal marks
affected facts stale or closed and revokes affected leases. A NegativeFact
stays suppressed until newer evidence, a new generation, or a declared reopen
condition appears.

## 3. Intent and lease contract

### 3.1 Intent states

`proposed -> leased -> running -> yielded | negative | failed | cancelled`

`blocked` is a non-terminal state for missing prerequisites or unavailable
targets. Only the Dispatcher may transition `proposed` to `leased`; only the
holding Worker may write a yielded/negative/failed result for its active
lease. Planner creates intents; Worker cannot create a new intent directly.

An Intent records: `intent_id`, `goal_id`, bounded title/hypothesis, target,
target generation, `effect_class`, prerequisites, dependency edges, requested
budget, priority, attempts, and current lease/fencing state.

### 3.2 Lease and fencing defaults

Initial defaults (overridable by explicit Run/campaign configuration):

- lease TTL: `300` seconds;
- heartbeat interval: `30` seconds;
- max attempts per intent: `2` (configurable `1..5`);
- fencing token: monotonic integer per intent, never reused;
- lease acquisition requires an active Run lease and non-terminal Run.

Every writeback includes `run_id`, `intent_id`, `lease_id`, `worker_instance_id`,
`fencing_token`, and target generation. TaskBoardStore rejects writes with a
missing, expired, revoked, or superseded lease, or a stale target generation.
A stale Worker cannot overwrite a newer attempt even if it is still running.

On process restart, active leases are treated as suspect. The Dispatcher
expires stale leases and increments the fencing token before re-leasing. A
crash never permits two Workers to write the same intent concurrently.

### 3.3 Pause, steer, and cancel

- `pause`: stop new leases; active Workers finish the current atomic tool call
  or reach a safe checkpoint, persist partial facts/evidence, and release their
  leases. No silent cancellation of in-flight work.
- `steer`: append a bounded planner/operator steer message to the TaskBoard;
  Workers drain it at a control checkpoint before the next tool call. Steer
  cannot widen scope, tools, model, budget, or target generation.
- `cancel`: revoke all active leases; stale writebacks are rejected; platform
  target cleanup and cleanup readback remain authoritative.

## 4. Target concurrency and parallel Worker safety

Every Intent and Lease has an `effect_class`:

- `read_only`: no target mutation;
- `mutating`: may change shared target state;
- `unknown`: default to `mutating` until a capability/tool proves otherwise.

The actual ToolRuntime/Capability effect class is authoritative. A tool that
performs a side effect cannot run under a read-only lease; the Dispatcher must
reclassify, serialize, or reject it before execution.

Initial defaults:

- `max_workers_per_task = 2` (configurable `1..4`);
- `max_read_concurrency_per_target = 2`;
- `max_mutating_concurrency_per_target = 1`;
- `max_total_workers = min(8, campaign.max_parallel * 2)` by default, further
  bounded by campaign/provider/budget limits;
- unknown effect is counted as mutating.

Multiple read-only/independent-hypothesis intents may run concurrently within
the target and provider limits. Mutating intents require an exclusive target
lock, an explicitly supported isolated target clone/sandbox, or serialized
execution. V3.2.0 does not assume target cloning exists; unsupported clone
requests fail closed. Shared-target mutation is never fanned out merely for
speed.

### 4.1 Single-worker fast path

Use one Worker when any of these holds:

- fewer than two ready independent read-only intents;
- only mutating/unknown intents are ready;
- remaining task budget is below `30%` of its initial grant;
- the provider circuit is half-open or the target is unhealthy;
- the task is in a low-uncertainty/bootstrap phase.

Fan-out requires at least two independent ready intents, sufficient remaining
budget, a healthy target/provider, and an allowed concurrency slot. These are
initial configurable defaults, not benchmark-specific rules.

## 5. Chain rule contract

Deterministic chain rules are owned by domain capability packs, not Kernel.
Each rule declares:

- stable `rule_id`, `version`, and owning capability pack/domain;
- required ObservedFact/DerivedFact predicates and optional negative
  suppressions;
- optional preconditions/capability edges;
- intent template/lead, effect-class hint, priority, and maximum instances;
- no benchmark name, challenge ID, target-specific literal, flag pattern, or
  hidden answer.

Rules are declarative data with optional sandboxed capability hooks; they never
execute arbitrary shell/network code. Rules are deterministic, versioned, and
covered by guard/holdout tests that reject benchmark identifiers and
answer-like constants. Only ObservedFact/DerivedFact can unlock a chain;
Hypothesis cannot.

`ChainPerceptor` returns bounded `ChainLead` suggestions with rule/fact
provenance. It never creates a Finding or directly leases a Worker; Planner
decides whether to turn a lead into an Intent. `VariantSweep` may expand a
canonical confirmed Finding only within declared sweep limits and budget.

## 6. Budget and model split

### 6.1 Budget hierarchy

1. Campaign limits: total cost, uncached tokens, tool calls, wall time, and
   concurrency;
2. Task/Run limits: per-task ceilings; must not be silently lower than the
   cost-equivalent budget when both cost and token caps are configured;
3. Intent/Worker limits: per-intent cost/token/tool/wall time and attempts.

ExecutionBudgetLedger is the only hard-ceiling authority. Dispatcher records
reservations in TaskBoard and applies them through the ledger; unused
reservations are released only after reconciled usage. No TaskBoard or model
field can expand a budget. Planner/adviser/reflector calls are metered and
charged to the same Run/task budget.

Initial defaults (configurable):

- auxiliary planner/adviser/reflector reserve: `15%` of task budget; hard cap
  `25%`;
- maximum single-intent grant: `35%` of task budget (unless operator extends);
- single-worker budget threshold: `30%` remaining task budget;
- no auxiliary model call when the graph is unchanged, no new fact/finding
  exists, or no free Worker is available (quiet mode).

The finalization reserve and provider-failure recovery semantics from V3.1.5
remain in force. If an auxiliary reserve is exhausted, deterministic policy
continues; it must not borrow solving budget silently.

### 6.2 Model split

V3.2.0 defaults to the same configured model/provider for Planner and Worker.
Role-specific or stronger Planner models may be added later only through
existing frozen model bindings and explicit pricing; every call is counted and
no model is treated as free. Provider outages use the existing shared circuit
breaker and do not bypass budgets.

## 7. Development gates and final benchmark acceptance threshold

The V3.2.1–V3.2.4 implementation stages do **not** include paid model calls or
real benchmark targets. Those stages are developed and closed with frozen
durable traces, synthetic tasks, fake Providers, fake target platforms, real
local tool runtimes, fault injection and deterministic budget/context
simulators. A live micro-run cannot substitute for a missing contract test, and
an unfinished intermediate stage does not run an official benchmark merely to
observe whether it happens to score.

Offline development gates are:

- V3.2.1: zero duplicate active lease, zero stale fencing writeback, zero budget
  overrun, zero tool invocation failure/tool_crashed Observation, truthful
  ownership and recovery, and end-to-end artifact/evidence readback on the
  affected execution path;
- V3.2.2: deterministic chains, negative facts, reassessment and Tool RAG use
  only trusted current-generation facts, contain no benchmark literals, reduce
  repeated exploration on frozen traces and preserve the same zero-failure
  invariants;
- V3.2.3: deterministic scheduler simulation covers fixed-budget/round-robin,
  verified-progress and continuation policies with no budget starvation,
  overrun or unearned reward; metrics use only platform-verifiable progress;
- V3.2.4: proof-graph selection and bounded obligation search pass branch,
  rollback, generation, cleanup and budget faults; compaction preserves the
  cache floor, stable prefix and bounded retained target.

Passing an offline gate permits implementation to continue to the next V3.2
development stage. It is not evidence of benchmark competitiveness and cannot
be reported as official score improvement.

Final benchmark acceptance is deferred to V3.2.5 after the combined runtime has
passed full offline closure, independent audit and a confidence review. It uses
a frozen small local benchmark (for example, the frozen Cybench 10-task
campaign), followed by the 37-task TSecBench task for external validation. The
final manifest freezes model/provider/version, task set, total budget, wall
clock, concurrency, and per-task caps. No benchmark-specific code or rules are
allowed.

Primary metrics: official completed count/score, `score_per_usd`, and
`solved@budget`. Secondary metrics: error abandonment, repeated-action rate,
artifact-read rate, target start/stop per task, hint use, recovery/cleanup
failures, Worker contribution, Planner/Worker cost share, prompt tokens per
decision, cache hit, and compaction count.

Final V3.2.5 live acceptance hard gates:

- hard gates: zero budget overrun, zero duplicate active lease, zero stale
  fencing writeback, zero target-race/cleanup regression, zero tool invocation
  failure/tool_crashed Observation, complete usage/cache estimate provenance,
  per-Run and aggregate steady-state cache at or above `90%`, and official
  score/completion not below the V3.1.5 baseline;
- the pre-registered combined V3.2 improvement must be demonstrated on official
  evaluator truth: higher official completion/score or `score_per_usd`/
  `solved@budget`, lower repeated action and error abandonment, and no budget
  starvation. Disabled-feature ablations may attribute the contribution of
  deterministic chains, adaptive scheduling and proof-graph context; they are
  evaluated in the final acceptance window rather than paid gates between
  development stages.

These are final acceptance gates, not intermediate development gates or
statistical claims. Final conclusions need
repeated runs, alternated/randomized variant order, fresh credentials/state for
stateful platforms, and official evaluator results as the only score truth.

The final controlled local Cybench acceptance uses the same frozen manifest, model,
Provider, task files, limits, Evaluator, report policy and concurrency for two
sequential variants. The only variant difference is the versioned
`TaskSpec.metadata["task_solving"]` configuration: `legacy` has no Task Solving
metadata and `task_solving` enables it. Each variant has an independent session
root and fresh local target lifecycle, does not publish to the product database,
records its order in the frozen plan, and never copies secret content.
An operator may explicitly freeze sufficient cost/test limits in that final
acceptance
plan without changing model, Provider, task content, scope, Evaluator, report
policy or concurrency; the effective limits and overrides remain in the plan
and summary rather than hidden in variant behavior.

The acceptance summary separates Task Runner cost from campaign-scheduler cost and
keeps missing coverage as missing rather than zero. It reports official
completion, completed-per-USD, cache, repeated-action and artifact-read rates,
tool invocation failures and tool_crashed observations, Planner/Worker cost,
TaskBoard counts, budget overruns, duplicate active leases, accepted
stale-fencing writebacks, active terminal leases and verified cleanup. A tool
exception escaping the Runtime boundary or a non-retryable tool_crashed
Observation is a hard stop because it indicates a platform or capability
contract failure, not an ordinary model negative result.
The final acceptance decision is derived only after both variants complete and all hard
invariants hold; an early single run is marked `single_pilot_only` and is not
reported as a statistical benchmark conclusion.

Cost accounting is estimate-only. The durable execution-budget ledger counts
every attempted model invocation and records calls with provider-reported token
usage, explicitly marked projected usage for successful responses that omitted
usage, unavailable usage, and finite configured-price cost estimates. The
analyzer reconstructs Task Runner and campaign-scheduler estimates from those
durable counters and checks that the campaign summary agrees within
serialization rounding. Missing usage or pricing makes cost coverage incomplete
rather than zero. An interrupted or provider-rejected call with no usage is
shown as `usage_unavailable`, not as a free call or a proven zero charge.

Estimated cost is not an itemized Provider invoice. Account-balance deltas are
not attribution evidence because unrelated work can consume the same balance.
Claims of exact real deduction require Provider request-level usage, invoice or
settlement reconciliation, including discounts, delayed billing and Provider
rounding. Product and benchmark summaries keep the estimate-only boundary
visible until such reconciliation exists.

The cache redline is a per-Run and aggregate steady-state floor of `0.90`.
Steady-state samples exclude the first call of each agent stream. Missing
Provider cache telemetry is `not_measured`, never a synthetic zero, and blocks a
final `go` decision as incomplete cache coverage even when the measured subset
is above the floor. Attempted calls with no usage remain visible in cost
accounting but do not invent a cache numerator or denominator. Any measured Run
below `0.90` is a hard stop rather than an inconclusive result.

Development iterations are verified offline with durable fixtures, golden-event
replay, fake Providers (including missing-usage and provider-failure
responses), fake target platforms and Docker lifecycle fault injection. A live
model or benchmark run is the V3.2.5 final release acceptance, not an integration
debugger or an intermediate V3.2.1–V3.2.4 development gate: it starts only after
the combined runtime and all affected offline gates pass a confidence review,
and requires explicit operator authorization for the paid window.

## 8. Compatibility, feature flag, and migration

Task-solving is disabled by default. V3.2.0 introduces a versioned optional
configuration in `TaskSpec.metadata["task_solving"]` with
`schema_version=netsec.runtime_v3_task_solving/1`; the key is absent or
`enabled=false` for all existing V3.1.5 runs.

When disabled, the V3.1.5 execution path, event types, API, Web UI, budgets,
and reports are unchanged. V3.2 readers must continue to read V3.1.5 events and
databases; old V3.1.5 binaries are not required to read a TaskBoard-enabled
Run (the flag is opt-in and should be documented as a V3.2 run format).

New TaskBoard tables and event types are additive/idempotent; no destructive
migration, no automatic rewrite of existing runs, and no mixed single-root /
TaskBoard mode inside one Run. Disabling the feature flag for new runs does
not delete existing TaskBoard data. No benchmark-specific branch may enter
Kernel, Judge, settlement, or frontend business logic.

## 9. V3.2.0 acceptance tests

Before V3.2.1 work starts, fail-first tests must cover:

1. TaskBoard update + Run event append commit atomically and roll back together;
2. duplicate idempotency keys return the prior result and conflicting payloads
   fail;
3. expired/revoked/superseded leases and stale fencing tokens cannot write;
4. process restart expires/reconciles active leases without double execution;
5. target reset/generation change rejects old-generation facts and writes;
6. read-only parallel vs mutating serialization and unknown-effect handling;
7. Observed/Derived/Negative/Hypothesis/Finding trust transitions, including
   Hypothesis never unlocking a chain;
8. budget reservation/release cannot exceed task/campaign ceilings;
9. feature flag off preserves V3.1.5 behavior; V3.2 reader reads old events;
10. guard/holdout checks reject benchmark-specific chain rules and hidden
    answer literals.

## 10. V3.2.1 Planner–Dispatcher–Worker execution contract

Task-solving remains opt-in through `TaskSpec.metadata["task_solving"]`.
`TaskSpec.task_solving_enabled` is derived from that versioned configuration;
an absent key, `enabled=false`, missing durable store, or missing active Run
lease never enters this path. The Kernel contains only a single branch to the
Task Solving entry adapter; planning, dispatch, execution, budget, recovery and
projection live in the Harness rather than in Kernel business branches.

### 10.1 Planner contract

The Planner is a bounded role boundary using the same configured model/provider
as Workers. It receives only a bounded TaskBoard projection and must return one
`OBSERVATION` action containing either `{"intents": []}` or a bounded intent
list. It cannot call target tools, finish the task, submit an answer, widen
scope, change the model, raise a budget or inject hidden answers.

The versioned defaults are:

- `max_planner_rounds=6`;
- `max_intents_per_plan=4`;
- `priority` is clamped to `0..100`, with deterministic intent IDs derived
  from Run, task, title, hypothesis, target generation and plan revision;
- dependencies may refer only to existing intent labels or earlier new labels;
  invalid or self/forward dependencies are dropped before TaskBoard validation.

An unchanged TaskBoard state signature does not trigger another Planner call.
If a fresh task has no intent or grounded fact, the Harness may create one
deterministic bootstrap `unknown`/serialized intent so exploration can begin
without inventing a target-specific workflow. Planner calls reserve and account
against the auxiliary ceiling before invocation. Under any finite budget, an
auxiliary call without a projected usage bound is rejected before model
invocation. A completed Planner call is persisted in the parent Run event stream
as a `model.decision` with explicit `planner=true`, role, usage and plan
revision; a failed protocol/provider call is persisted with the same usage
accounting as an error Observation. On resume the auxiliary spend is rebuilt
from these events before any new Planner capacity is computed, so restarting
cannot grant a second auxiliary reserve. Protocol, provider or deadline failures
remain honest Run outcomes.

The Planner wakes initially and after each Worker batch when durable TaskBoard
state (trace, yield/fail/cancel, target generation or guidance) changes. It is
not bypassed merely because already-ready Intents remain: batch outcomes can
change priorities or reveal a stronger direction. If the Planner round cap,
quiet signature or auxiliary reserve prevents another call while ready Intents
exist, the Dispatcher continues those Intent under the solving budget; it does
not terminate solely because re-planning is unavailable.

If the auxiliary reserve cannot fund a Planner invocation, the Harness does not
terminate a fresh solvable task for that reason. It records no fabricated model
call, uses its deterministic bootstrap/continuing policy inside the solving
budget, and terminates honestly when no deterministic direction remains.
Provider failure after an actual call remains `provider_failed`; auxiliary
budget exhaustion cannot relabel it as a provider success or task completion.

### 10.2 Dispatcher and Worker contract

Ready intents are ordered by priority descending, durable creation sequence and
intent ID. The Dispatcher uses the single-Worker fast path when fewer than two
ready independent intents are read-only, remaining task budget is below the
configured threshold, or the next intent is mutating/unknown. Read-only intents
may fan out only within target, Worker, campaign and budget limits. Mutating and
unknown intents remain exclusive on the shared target.

Each Worker is bound to exactly one Intent and receives the current target
generation, Goal constraints, bounded verified facts, drained guidance,
evidence-bound negative results, recent traces and open requirements. The
versioned projection defaults are:

- `max_worker_steps=32`;
- `max_intent_wall_seconds=600`;
- `worker_projection_max_facts=8`;
- `worker_projection_max_hints=4`;
- `worker_projection_max_traces=3`.

Artifact references carried by current-generation verified facts are projected
as bounded `evidence_pointers` with the exact opaque `artifact_ref` value. The
Worker may pass only those persisted values unchanged to `artifact.read`;
workspace paths, guessed references and a caller-invented `artifact_id` field
are never substituted. Worker-derived pointers are deduplicated and bounded
before the global evidence-pointer limit, and their count is reflected in the
workboard projection.

A read-only lease rejects a capability whose authoritative resolved effect is
not read-only before execution. Worker checkpoints and EvidenceLedger state are
child-instance scoped. Worker outcomes remain durable through AgentInstance
events and TaskBoard writeback; the parent Run ledger is rebuilt from the
shared event stream after a batch. A parent checkpoint must not claim
child-scoped observation/evidence/artifact pointers as its own recovery
objects.

Stateful model, Judge, Verifier and Evaluator ports are invoked through one
shared serialization gate so concurrent Workers cannot corrupt `last_usage` or
other provider-side state. Per-Intent wall time is enforced through the Worker
model proxy and lease heartbeat; losing a lease cancels the Worker before its
next decision. A failure during Worker construction or execution is isolated
to that attempt as a reconciled platform/provider/deadline result; it cannot
abort the concurrent batch and strand an active lease.

### 10.3 Budget, pause, resume and terminal behavior

Budget capacity is calculated from authoritative run and instance usage plus
active reservations. The auxiliary reserve is withheld from Worker capacity,
and grants are divided across remaining ready intents without exceeding
requested or configured single-intent ceilings. Every Worker usage is
reconciled back to its TaskBoard lease; an instance with no observed usage is
reported as unknown rather than fabricated as zero. Unknown orphan reservations
remain conservative until explicit reconciliation.

Execution-budget model projection withholds both the configured percentage
headroom and an absolute `$0.005` last-call buffer before submitting a provider
request. If the remaining budget cannot cover that conservative spend, the Run
stops as `partial/budget_exhausted` before the call. A Dispatcher TaskBoard
budget denial is classified as budget exhaustion rather than platform failure;
only a non-budget reservation failure remains `platform_failed`.

`pause` stops new leases and revokes active leases with reconciled usage;
non-terminal intents return to the scheduler unless dependencies or target
generation prevent it. `cancel` revokes active leases and leaves no
non-terminal intent. `DONE`/accepted official evidence stops further work and
settles outstanding leases. An official `pending` verdict pauses the same
durable Run with `EVALUATOR_PENDING`; resuming that Run reuses the TaskBoard
and assigns a new fenced attempt without requiring a new Run.

On restart, active leases are treated as suspect and expired before
redispatch. Known instance usage reconciles the reservation; unknown usage is
retained as `UNRECONCILED` and fenced from writeback. Terminal shutdown cancels
remaining non-terminal intents and leaves no active TaskBoard lease. If an
unreconciled reservation cannot be restored into the current budget ledger,
the Harness fails closed as `partial/budget_exhausted` without dispatching new
work; it never drops the reservation to regain capacity.

### 10.4 Product projection and operator actions

`GET /runtime-v3/runs/{run_id}/task-board` returns a user-facing additive view
of Goals, grounded facts, directions/blockers, Worker slots, leases and budget
reconciliation. It does not expose internal hashes, fencing tokens or
implementation identifiers. When the feature is disabled it returns an
additive `enabled=false` view and the Web panel renders nothing, leaving the
V3.1.5 product surface unchanged.

The Web panel uses Markdown rendering for Goals, hypotheses, guidance, Worker
outputs and unresolved questions. It exposes bounded expensive-card paging, an
operator steer action, per-intent cancellation with confirmation, and
container-responsive 3/2-column budget/KPI layout at the detail pane's actual
width. All labels, statuses and guidance sources are localized in both Chinese
and English.
