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
accepted is the only official success. Recovery with an unknown evaluator
submission outcome pauses instead of replaying the submission blindly.

Every finalized or paused session writes a typed
`netsec.runtime_v3_competition_bundle/1` JSON file at
`<session-root>/competition_bundle.json`. It contains:

- challenge/session/Run identity, task type, adapter, target and relative
  attachment names;
- session/Run status, terminal reason, extraction mode, bounded answer and
  top-level accepted flag;
- latest official verdict and bounded evaluator attempt history;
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
workspace, SQLite, artifacts and Run budgets. When aggregate cost/token/tool
ceilings are present, preflight requires every task to have a finite effective
cap and rejects a campaign whose total is below the sum of those per-task caps.
One task's timeout, budget exhaustion or failure is recorded in its own entry
and does not prevent other entries from running. A persisted campaign result is
written beside the session directories.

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
Every wave decision, including fallback reason and usage, is appended to
`<sessions-dir>/<campaign_id>.scheduler-decisions.jsonl` and summarized in the
campaign result. No hidden expected answer, benchmark name or target-specific
heuristic participates in ordering.

The director has its own finite decision/token budget. `max_decisions` defaults
to 8 and also bounds malformed attempts. `max_total_tokens`,
`max_uncached_tokens` and `max_cost_usd` may be explicit; otherwise token
reserve is derived conservatively and cost reserve is derived from reviewed or
explicit provider pricing whenever the campaign carries an aggregate cost cap.
An unpriced model cannot participate under a cost ceiling. When aggregate
campaign limits exist, preflight requires the per-task ceilings plus the
scheduler reserve to fit inside the campaign ceiling. When a campaign-wide wall
deadline is present, slice size is automatically capped so every task can
receive a first turn whenever the deadline permits it.

## Persistence and recovery

The hydrated challenge and staged attachments are durable inputs. The session
manifest persists the absolute wall deadline, workspace seed mappings and
lifecycle state, so restart recovery can reattach to the same Run without
reading model memory or a target-specific solve plan. A paused/interrupted
session keeps its staging directory and workspace; resume seeds only missing
files and never overwrites existing content.
Secrets remain referenced by the challenge secret source and are never written
into the competition result.

After a session reaches a terminal state, the result bundle is written, and only
then is the temporary `.competition/<challenge>/attachments` stage removed by
default. The original task attachments, session database, result bundle and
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
