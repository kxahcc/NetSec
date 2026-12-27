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
- optional `max_steps` / `wall_time_seconds` overrides;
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
6. waits for one truthful terminal or paused session;
7. extracts the answer from official evaluator acceptance, model submission or a
   bounded regex when explicitly configured;
8. writes `competition_bundle.json` and returns exit code, database/result/
   report/bundle paths, artifacts and attachments.

Official benchmark/CTF success still comes only from the evaluator contract. A
regex or model answer cannot turn a rejected official submission into accepted.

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
