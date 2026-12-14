# Competition Harness

Status: implemented.  
Authority: root `最终改进方案.md`, Phase 3 blueprint P3.7 and this document.

## Declarative task

A competition manifest declares:

- challenge ID;
- prompt;
- optional target;
- a local headless challenge template;
- local attachment paths;
- solution extraction mode.

It does not contain benchmark branches, fixed tools or solve stages. Unknown
fields fail validation. Attachment paths must resolve inside the task directory
and may not escape through absolute paths or `..`.

## Execution

`CompetitionHarness`:

1. reads and validates the competition task;
2. patches the prompt/target into a hydrated `HeadlessChallenge`;
3. copies attachments into durable staging and seeds the isolated session
   workspace;
4. submits through `ChallengeSessionManager` and therefore the same
   HeadlessRunner/AgentKernel;
5. waits for one truthful terminal session;
6. extracts the answer from official evaluator acceptance, model submission or a
   bounded regex when explicitly configured;
7. returns exit code, database/result/report paths, artifacts and attachments.

Official benchmark/CTF success still comes only from the evaluator contract. A
regex or model answer cannot turn a rejected official submission into accepted.

## CLI

```sh
netsec competition \
  --task competition.yaml \
  --sessions-dir runtime-v3-competition-sessions \
  --session-id optional-id
```

The command emits a `netsec.runtime_v3_competition_result/1` JSON object and uses
the session exit code.

## Persistence and recovery

The hydrated challenge and staged attachments are durable inputs. The session
manifest persists workspace seed mappings, so restart recovery can seed a fresh
isolated workspace without reading model memory or a target-specific solve plan.
Secrets remain referenced by the challenge secret source and are never written
into the competition result.

After a session reaches a terminal state and the result has been extracted, the
temporary `.competition/<challenge>/attachments` stage is removed by default. The
original task attachments and retained session artifacts remain the durable data.

## Verification

Tests cover:

- prompt and target projection;
- attachment discovery, staging and workspace seeding;
- official evaluator accepted result with exact model answer;
- regex extraction;
- end-to-end CLI execution;
- attachment traversal/missing-file rejection;
- SQLite/result/report/artifact collection through the normal session lifecycle.
