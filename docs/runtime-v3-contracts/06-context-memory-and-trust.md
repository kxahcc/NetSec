# Context, Memory and Trust

Context sections:

1. stable system/operator prefix;
2. stable TaskSpec/adapter contract;
3. compact run workboard;
4. append-only typed action + observation history;
5. evidence/artifact pointers;
6. evaluator or user feedback;
7. pending action/decision state.

Large raw output stays in artifacts. Every observation, including non-zero
process exits and HTTP error responses, receives the same bounded output excerpt
plus artifact/evidence pointers. The model never has to repeat an action merely
because the platform exposed only an exit status. Shell observations include the
real exit code, and truncated output can be paged through `artifact.read` using
the opaque `artifact_ref` projected in evidence pointers.

Stable task, Role/Skill and terminal semantics stay in the system prefix, along
with the deterministic professional-command catalog. Active capability schemas
and allowed control actions are exposed to the provider through native function
definitions in its standard `tools` array. The provider-rendered tool prefix and
system prefix are stable while the active pack set and execution availability
are unchanged; pack activation or deactivation changes only those definitions,
never the immutable task program. The model does not receive or construct a
custom JSON action envelope.

Run history is an append-only sequence of assistant native `tool_calls` paired
with `role=tool` observations. A bounded provider-native ordered batch is
drained in provider order before the next model call; its queued steps are not
counted as additional provider invocations or token usage, and `finish`/`ask`
ends later calls in that batch. Stored platform action JSON is translated at the
transport boundary and is never shown as a model example. Assistant history never
contains the runtime transcript wrapper (`entry_type`, `turn`, `content`) or
platform-owned fields such as `evidence_refs`. The compact current-state tail
contains only per-turn state, evaluator feedback, memory, mutation guidance and a
bounded projection of the newest evidence pointers. Every observation history
row retains its opaque `artifact_ref`, so older evidence remains reachable without
repeating the full pointer set in every prompt. The steady-state prompt-cache
floor is 90%, covering the serialized native tool definitions plus append-only
history; real provider validation is required for a release candidate.

V3.1.4 proof-graph workboard fields belong only to the current-state tail. They
must not modify the stable system/tool prefix or earlier history messages.
Because the dynamic proof fields remain in each immutable state message, the
proof-graph path has its own cache acceptance: a changing workboard across a
real compaction boundary must keep the provider-wire steady-state hit rate at or
above 90% in the steady windows on both sides without prefix drift outside the
declared compaction transition. Initial warmup, a resume or budget extension that
creates a new provider request chain, and the compaction transition itself are
cold-prefix points and are excluded from the 90% window rather than treated as
prefix drift. Release validation must use provider-reported cache telemetry;
providers that omit it remain `not_measured` and may not be reported as passing
the live hit-rate gate.

Static workspace conventions belong only to the stable system prefix rather than
being repeated in every current-state tail. Bilingual user-report instructions
and the corresponding completion gate are active only when the TaskSpec sets
`metadata.require_user_reports: true`; scoring benchmark tasks may set `false`
and rely on the platform's deterministic final report instead. The same flag
controls the model prompt, dynamic guidance and Kernel gate, so a task is never
asked to produce report files that the platform does not validate.

Judge verification uses the same canonical observation payload projected to the
model for each cited evidence record: target/status, structured fields and the
bounded output excerpt, redacted and capped before the Judge prompt. A platform
summary label such as `HTTP 200` alone is never the only content available to the
Judge, and platform-only handles remain excluded.

The same stable prefix contains the current Agent profile, on-demand Skill
manifests and an `available_roles` catalog for delegation-eligible roles. Each
role summary exposes only public coordination metadata: role, profile id,
domains, task types, concise mission summary and Skill ids. The model uses this
catalog to decide whether to continue itself or delegate to a specialist. The
platform validates Role allowlist, depth and budgets, but does not choose the
specialist or prescribe a workflow. Keeping this catalog in the stable prefix
allows the prompt cache to reuse it while the volatile current-state tail
changes.

Compaction preserves objective, unresolved evidence gaps, mutation/cleanup state,
evaluator states and terminal candidates.

An opt-in `TaskSpec.metadata.context_selection_policy` with
`mode: proof_graph` derives a read-only graph from durable Observation,
Evidence, Artifact, accepted Verdict/Finding and official Evaluator facts.
Obligations cover official completion, required evidence kinds, coverage gaps,
pending cleanup and the generic evidence requirement. The model-visible
workboard exposes only natural-language `open_requirements`, `verified_facts`
and `next_evidence_checks`; internal graph/evidence/observation/finding IDs and
hashes remain excluded. Selection always preserves a bounded recent tail and
ranks the remaining observations/evidence by verified source, obligation
relevance, graph degree, trust, generation and recency. It never rewrites the
append-only `history`, stable prefix or canonical evidence. Legacy selection is
the default; missing/invalid policy fields fall back to legacy with generic
operator guidance rather than exposing the policy value.

In the same opt-in mode, `reflect` exposes an optional bounded `proof_plan`
argument. The plan may contain at most 32 uniquely labelled nodes, one root,
depth six and three focus nodes; internal nodes cannot carry verification
signals. Allowed leaf signals are `accepted_finding`, `official_complete`,
`cleanup_verified` and `evidence:<kind>`. Platform code evaluates AND/OR status
only from canonical evidence/findings/official/cleanup state; model priority,
focus and text cannot mark a node satisfied. The latest valid plan is recovered
from durable Reflect action arguments after resume, its open leaf frontier is
bounded by `max_checks`, and an invalid later proposal falls back to the previous
valid plan or the base next-evidence checks without terminating the Run.
Model-visible frontier entries contain only sanitized labels, relation/status
and a generic verification hint. No inner ID, raw hash or internal state is
exposed, and a satisfied proposed plan never overrides base requirements or
terminal authority.

H4.1 fixes the ContextBuilder compaction contract:

- the frozen `model_bindings["planner"]` supplies the effective role `max_context_tokens`;
  when a provider `context_window_tokens` is also present, the smaller value is
  the safety ceiling. The context profile remains 900K/1M with cache-safe
  watermarks 316,800/320,000 rather than treating the provider maximum as a
  prompt target;
- compaction triggers only at an explicit entries policy or a real provider
  prompt high watermark after at least eight newly appended entries. Queued
  native batch actions that do not call the provider do not overwrite the last
  measured prompt token count; a successful compaction resets that measurement;
- the cut is an action boundary so retained history starts with a complete
  native `tool_calls`/`role=tool` pair. The retained tail and bounded checkpoint
  target at most 25% of the watermark; a single unsplittable latest pair is kept
  intact instead of corrupting pairing;
- each generation incrementally summarizes only newly compacted rows and merges
  the prior summary. It preserves task objective/scope/outcome, artifact refs,
  unresolved observations, pending restoration, latest evaluator feedback and
  terminal candidates without double-counting prior rows;
- the checkpoint is a model-visible recovery summary, not a truth source. Scope,
  permissions, evidence identity, mutation state, evaluator authority and
  terminal state remain authoritative in canonical events and the EvidenceLedger.

Forbidden in model context/action:

```
obligation_id, coverage_debt, proof_debt, settlement,
claim_repair, report_fields schema, oracle_response_contract
```

Untrusted target/tool content is source-labelled and never promoted to platform
instruction. Benchmark/competition mode disables cross-run memory by default.

H4.2 memory contract:

- four layers are explicit: `agent_instance` (private current instance),
  `work_session` (same project + session), `project` (confirmed read-only
  project facts), and `global_knowledge` (opt-in read-only catalog; not
  auto-injected);
- `MemoryProfilePolicy.mode` is enforced as disabled/read/read_write;
  `max_records` and per-layer TTLs (`working`, `work_session`, `project`) bound
  recall and retention. Shipped SQLite memory is enabled by default with
  Preset/Role `read_write`/8 records, while Knowledge remains off by default;
- candidate target/tool observations remain in the private instance layer and
  carry source run/observation/evidence/artifact pointers, confidence, scope,
  TTL and `candidate` trust. They never automatically become confirmed project
  facts;
- Project confirmed facts require an accepted Judge/Verifier verdict with
  evidence or explicit `promote` by `judge`, `verifier` or `platform` with at
  least one evidence id. Cross-project promotion is rejected; `promote` cannot be
  driven by model action parameters;
- competition/evaluated tasks disable WorkSession/Project/Global cross-run
  recall and writes unless task metadata explicitly sets `cross_run_memory=true`
  and policy is writable; same-run AgentInstance working memory remains private;
- evaluator/submission content, credentials and secret/flag shapes are never
  written; delete/expiry scrubs summary/target/evidence/artifact content and
  writes audit rows without copying the body. SQLite legacy rows are migrated
  to scrubbed tombstones with secure delete enabled;
- model-visible memory projection contains only scope, kind, target, summary,
  source/source_ref, trust, confidence, created/expires time and opaque
  `artifact_refs`; internal memory/source/evidence handles are excluded. Memory
  lives in the dynamic tail and never changes the stable prefix/hash.

Live context projection adds a frozen `ModelVisibleLiveContext` to the stable
system/task prefix: policy status, allow/deny scopes (redacted), allowed HTTP
methods, destructive ceiling, authentication flag, mutation/raw modes, approval
TTL, time window and redacted notes. `policy_id` and `project_id` are
excluded. Because ordinary turns and resume reuse the same frozen policy, the
prefix remains cache-stable; a policy change requires a new Run and produces a
new prefix identity.

H6.1 samples context only as bounded counters and hashes (`HarnessContextSample`):
stable prefix identity, history/observation/evidence pointer counts, active and
resident tool counts, tool-surface hash, control-action count, compaction
generation, context-selection mode, proof node/edge/open/satisfied requirement
counts, proof branch/frontier counts and per-layer memory recall counts. The sample is stored on
`model.decision` for metrics and never enters `ModelVisibleContext`. Memory
scope violations are computed from raw recall scope keys before projection and
surfaced as a typed gate; the sample omits the keys themselves.
