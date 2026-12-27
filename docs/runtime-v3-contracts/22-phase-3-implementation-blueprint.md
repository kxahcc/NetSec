# Phase 3 Implementation Blueprint

Status: implementation plan  
Authority: `docs/design/runtime-v3-authoritative-design.md`, `04-capability-and-environment.md`,
`14-phase-3-capability-packs.md`, `16-phase-5-task-benchmark-adapter.md`, and
`18-phase-7-headless-cli.md`.

This document turns Phase 3 into an executable work plan. It does not create a
second architecture authority. If this document conflicts with the authoritative design or
the capability/environment contracts, those higher layers win.

## 1. Closed Prerequisites

Phase 3 implementation may proceed from the R248 baseline:

- clean code commit `eedb280afa16654d5b6d4d14d296f97e5a84491a`;
- release unit `3595 passed`, guard `174 passed`, deterministic replay passed;
- frontend typecheck/build/bundle passed;
- holdout `154 passed`;
- no live run is included in this evidence.

The architecture contract now enforces focused ownership limits, including:

- `app.py <= 600` lines with route groups composed outside the application factory;
- `runtime_v3_execution.py <= 2400`, `model_config.py <= 1600`,
  `route_knowledge.py <= 1400`, `mcp_config.py / mcp_probe.py <= 1000`;
- Product, WorkSession and capability-result modules remain under their
  responsibility-specific limits in `test_runtime_v3_architecture_contract.py`;
- no legacy `app_helpers` bridge, compatibility re-export, or frozen V2
  execution module may return to the V3 tree.

## 2. Goal

Phase 3 must make Runtime V3 capable across web/API, generic execution,
cryptography, binary/reverse, forensics, CTF/challenge and host/AD tasks without
adding task-specific branches to:

- AgentKernel action/observation semantics;
- Judge or Outcome Verifier authority;
- terminal/settlement logic;
- model-command parsing;
- frontend business logic.

The intended extension boundary is:

```text
new domain       -> capability manifest + provider handlers
new deployment   -> ExecutionEnvironment profile + provider adapters
new benchmark    -> declarative TaskAdapterSpec + evaluator oracle
new MCP service  -> MCP descriptor + provider adapter
```

Adding one of the above must not require editing Host claim contracts, report
settlement, benchmark-name conditions or fixed command parsers.

## 3. Non-Goals

- Do not upload or depend on the complete development Kali VM.
- Do not turn task text, benchmark names, file names or model prose into domain
  routing rules.
- Do not make the platform choose the next security mechanism for the model.
- Do not require the model to maintain observation, evidence, artifact,
  obligation or settlement handles.
- Do not make evaluator acceptance depend on platform shape matching alone.
- Do not add a second model-visible tool system or V2 ToolSpec bridge.
- Do not treat a missing provider, missing binary or unsupported benchmark as a
  Host crash.

## 4. Decision and Authority Boundary

| Decision | Owner | V3 contract |
| --- | --- | --- |
| Goal interpretation, hypothesis, next mechanism, tool choice, claim scope | model | semantic action |
| Scope, policy, approvals, effect class | platform | ToolRuntime |
| Provider selection inside the declared chain | platform | capability resolution |
| Observation normalization, artifact/evidence identity | platform | observation/evidence ledger |
| Claim judgment | Judge | evidence-bound verdict |
| Objective verifier outcome | Verifier | OutcomeContract |
| Official challenge verdict | evaluator/oracle | EvaluatorFeedback |
| Terminal state, cleanup debt, report provenance | platform | kernel/termination/report |

The model sees capability descriptions and observations, not provider internals.
The platform sees provider identity and evidence identity, not a requirement to
parse arbitrary model-authored command syntax.

For evaluated challenges, the model-visible stable prefix must include a safe
projection of the `OutcomeContract`:

- `outcome_kind`;
- success conditions;
- whether official submission is required;
- a completion instruction stating that the goal is the requested
  flag/solution/proof and official acceptance;
- that findings are intermediate evidence, not challenge completion;
- that `finish` without official acceptance is not success.

Internal obligation, proof-debt, oracle-schema and settlement fields remain
hidden. The model receives semantic goal and feedback, not platform control
state.

### 4.1 Agent capability model

Phase 3 strengthens the Agent primarily through composable agent surfaces, not
through task-specific Python branches:

| Capability surface | What it contributes | What it must not become |
| --- | --- | --- |
| Role | responsibilities, decision style, delegation boundaries, role-specific completion behavior | a hidden workflow or class-specific execution loop |
| System prompt | mission framing, trust rules, success semantics, tool-use and reflection policy | benchmark payload, target routing or command parser |
| Skills/knowledge | professional methodology retrieved on demand | automatic class-to-step scripts |
| Tool catalog | semantic actions, schemas, provider-neutral availability and feedback | one function per benchmark quirk |
| Orchestration | generic act-observe-reflect-plan/delegate loop under budgets | “if task_type/domain then run these fixed tools” |
| Context | stable task prefix, bounded observations, evidence pointers, evaluator feedback, capability health | duplicated internal state machines or hidden handles |
| Memory | durable semantic facts retrievable across steps/runs when enabled | truth authority or required portable dependency |
| State | append-only events, checkpoint, reducer, leases and terminal truth | prompt-dependent reconstruction |
| Model | target exploration, mechanism selection, hypothesis, tool choice and solution construction | platform-selected answer |
| Harness | scope, policy, execution, evidence identity, retries, terminal and official feedback transport | vulnerability reasoning or target-specific procedures |

The practical rule is:

```text
improve prompt/role/skill/tool/context/orchestration first
add generic platform mechanism second
add domain handler only when a genuinely new executable capability is required
never add a benchmark/target-specific branch
```

A new security technique normally means a new Skill, better tool description,
new observable facts, or a new provider capability. It does not normally mean a
new branch in Host/Kernel/settlement.

### 4.2 Thin harness, capable agent

The harness is allowed to know:

- the task objective and success authority;
- authorized scope and current capability availability;
- what tools can do and what their observations mean;
- how to preserve event/evidence/checkpoint identity;
- how to return evaluator feedback.

The harness is not allowed to know:

- a preferred vulnerability class for a target;
- which payload or exploit path should be tried next;
- a benchmark-specific solve sequence;
- hidden “must run tool X after observation Y” workflows;
- conversions of arbitrary model commands into harness-private DSL.

Reflection, retry after contradictory evidence, tool switching, and solution
revision belong to the model loop. Mechanical retry/backoff, idempotency,
deadline, scope and cleanup enforcement belong to the harness.

### 4.3 Capability growth path

For each domain, capability growth follows this order:

1. define the role and mission language;
2. write/load domain Skill methodology;
3. expose professional tools with semantic descriptions and bounded schemas;
4. add context facts the model actually needs;
5. add generic orchestration hooks such as delegated subagents or evaluator
   feedback;
6. add a provider handler only for an executable capability not already covered;
7. add an evaluation fixture and capability-floor test.

This prevents “one feature, one special branch” growth and keeps the model in
control of exploration.

## 5. Target Architecture

```text
Challenge / Adapter
  -> TaskSpec + OutcomeContract + optional EvaluatorContract
       -> ExecutionEnvironment profile
       -> CapabilityPack catalog ceiling
       -> CapabilityPackRegistry
            -> core capabilities
            -> domain capabilities
            -> MCP capabilities
       -> preflight
       -> AgentKernel
            -> ModelPort
            -> RuntimeV3ContextBuilder
            -> ToolPort / ToolRuntime
                 -> provider chain
                 -> local/container/platform/MCP/Python/QuickJS handler
            -> EvidenceLedger / Judge
            -> Verifier / Evaluator
            -> EventStore / Checkpoint
       -> report + terminal projection
```

Dependency direction remains:

```text
contracts
  <- runtime_v3 core
       <- control-plane composition
            <- API / headless CLI
                 <- frontend
```

## 6. Capability Manifest

### 6.1 Required identity

Each pack manifest must have:

- stable `pack_id`;
- `version`;
- `owner`;
- `source` URI or reviewed provenance label;
- domains and human-readable description;
- dependencies;
- capability descriptors;
- deterministic `manifest_hash`;
- optional reviewed metadata.

The hash binds version, owner, source, dependencies, capability schemas,
provider chains and effect metadata. It is not derived from active task,
benchmark, prompt history or target.

### 6.2 Capability descriptor

Each capability declares:

- stable capability ID;
- domain tags;
- semantic description used by capability search;
- bounded JSON input schema;
- output/observation kinds;
- static effect class;
- optional argument-driven effect policy;
- scope requirement;
- provider chain;
- timeout, risk and cost class;
- cleanup requirement;
- provider-specific metadata.

### 6.3 Validation

Fail closed on:

- duplicate pack IDs;
- duplicate capability IDs across packs;
- missing or cyclic pack dependencies;
- dependency outside the environment ceiling;
- malformed effect policy;
- missing capability handler for every advertised local provider;
- invalid provider ordering.

Failure is a typed observation before or during execution, never an import-time
crash caused by one optional domain.

## 7. Execution Environment and Provider Chain

### 7.1 Environment contract

`ExecutionEnvironmentSpec` stays the single deployment descriptor:

- kind: local VM, container, platform sandbox, remote MCP or hybrid;
- workspace and artifact roots;
- network and filesystem policy;
- shell/browser/binary/long-process/persistent-workspace support;
- `allowed_packs` ceiling;
- advertised provider kinds;
- resource and deadline limits.

### 7.2 Resolution algorithm

For each capability:

1. intersect installed catalog with environment `allowed_packs`;
2. resolve the ordered provider chain against advertised providers and
   registered handlers;
3. run preflight for binary/runtime dependencies;
4. expose only available or explicitly unverified capabilities to the model;
5. project unavailable reasons into `ContextWorkboard.capability_health`.

Read-only capabilities may advance to the next provider after timeout or
transport failure. Mutating/external-side-effect capabilities must stop after a
possible effect and enter readback/cleanup handling.

### 7.3 Provider interface

```python
CapabilityHandler(
    arguments: Mapping[str, Any],
    task: TaskSpec,
    provider: CapabilityProviderKind,
) -> Observation | Mapping[str, Any]
```

The interface stays semantic. Provider implementations own local path, remote
endpoint, MCP naming and transport details.

## 8. Dynamic Discovery and Activation

The installed catalog, environment ceiling and active pack set are distinct.

- Initial active packs come from adapter/request data intersected with the
  environment ceiling.
- `capability.search` searches descriptions and observed gaps.
- Search returns manifest hash, provenance, dependency closure and matching
  capability IDs.
- Activation adds the dependency closure atomically inside the ceiling.
- Active manifests are restored from durable observations/checkpoints on resume.
- Inactive capabilities are absent from the provider-native `tools` array.
- Search/activation changes only the deterministic active-capability tool
  definitions and professional-command catalog segment; it never rewrites the
  immutable task prefix, model history or historical events. Per-turn status
  stays in the volatile tail.

## 9. Domain Pack Design

Domain code is limited to:

- declarative capability descriptors;
- provider handlers;
- pure domain primitives;
- optional fixed-argv read-only CLI wrappers;
- domain-specific tests and fixtures.

Domain packs must not own:

- Host stages or claim lifecycle;
- settlement/repair DSL;
- benchmark terminal decisions;
- frontend state;
- global target routing.

### 9.1 Initial pack set

| Pack | Required capabilities | Provider expectations |
| --- | --- | --- |
| web-api | HTTP, browser, OpenAPI/schema inspection, session handling | local process, platform API, MCP, Python |
| exec-whitebox | shell, file read/write/patch, search, process/session | native/container/platform/MCP |
| crypto | encodings, hashes, number theory, RSA/ECC helpers, z3/openssl optional | Python, native process, remote compute |
| binary-re | file identity, strings, ELF, disassembly, symbols, mitigations, gdb/r2 optional | native/container/platform/MCP |
| forensics | metadata, signatures, archives, pcap, disk/memory tools | native/container/platform/MCP |
| ctf | archive inspection, flag-candidate scan, script execution | Python/native/platform |
| host-ad | nmap, SMB, NetExec, impacket, credentials, AD discovery | native/platform/MCP |
| mcp | approved remote tools/resources | remote MCP only |

Domain outputs remain untrusted observations until evidence, Judge and
objective authority close them.

## 10. ChallengeSession

Competition and headless execution require a first-class session object rather
than a collection of process-local closures.

### 10.1 Session fields

- `session_id`, `challenge_id`, `run_id`;
- task prompt and attachments;
- environment profile and provider catalog snapshot;
- adapter/evaluator contract snapshot;
- workspace, artifact and SQLite paths;
- wall-clock deadline, model/tool/token budgets;
- cancellation token and process/container handles;
- log retention and artifact retention policy;
- terminal result and cleanup state.

### 10.2 Lifecycle

```text
created
  -> validated
  -> environment_resolved
  -> running
       -> paused | recovering | awaiting_evaluator
  -> succeeded | partial | failed | cancelled
  -> cleaned
```

`cancelled` and `failed` must still run cleanup and flush durable evidence.

### 10.3 Concurrency

Support multiple sessions in one process with:

- isolated run IDs and workspaces;
- per-session deadlines and cancellation;
- bounded model/tool concurrency;
- no shared mutable capability active-set;
- deterministic event ordering per run;
- rate-limit/provider quota coordination at the platform boundary.

## 11. Adapter, Evaluator and Oracle

Adapters are declarative and contain no vulnerability reasoning.

The adapter/protocol layer is an I/O and authority boundary only. It is not an
agent workflow. It never selects a target, chooses a vulnerability class,
instructs which tool to run, rewrites the model's reasoning, or holds a
benchmark-specific solve plan. The model solves the task; the protocol layer
transports the model's proposed solution and returns normalized official
feedback.

```yaml
adapter_id: ...
task_type: benchmark | ctf | web | ...
objective: ...
target: ...
capability_packs: [...]
outcome_contract: ...
evaluator:
  submission: ...
  response: ...
  oracle: optional
termination:
  mode: evaluator
```

Rules:

- evaluator verdict is the only accepted benchmark/CTF success authority;
- platform shape match is not proof of official acceptance;
- every evaluator verdict/failure/pending state becomes model-visible feedback;
- pending responses are bounded by deadline and poll contract;
- unknown evaluator schema fails configuration validation, not Host execution;
- adding a benchmark changes adapter data only.

### 11.1 Why benchmark-specific static implementations are forbidden

Benchmark integration must not grow a family of hand-written classes such as
`BenchmarkAVerdict`, `BenchmarkBPoller` or `CTFSubmissionAdapter`. Those classes
move version-specific quirks into runtime code and turn every new evaluator into
a core patch.

The implementation uses three layers:

```text
declarative AdapterContract
  -> generic ProtocolInterpreter
       -> transport implementation
       -> bounded declarative mappings
       -> normalized EvaluatorFeedback
```

Only the transport is executable code. Request shape, response fields, status
vocabulary, polling and feedback mapping are data.

### 11.2 Declarative protocol contract

The contract must describe, without arbitrary code:

- challenge source mode: inline task, local file, remote manifest or plugin;
- attachment declarations and local path mapping;
- submission endpoint, method, headers and authorization reference;
- request encoding: JSON, form, multipart, raw text or raw bytes;
- body field mapping from solution/task/adapter values;
- response decoding: JSON, text, form or raw bytes;
- extraction by JSON Pointer, header path, HTTP status or bounded regex;
- value transforms: trim, lower/upper, boolean/int coercion, enum aliases,
  first-match and bounded capture group;
- normalized accepted/pending/rejected vocabulary;
- retryable and transport-error classification;
- submission ID, score, message and model-feedback paths;
- oracle endpoint, poll timing, deadline and extraction map.

No mapping may import Python, access the filesystem, execute a command or read a
secret directly. Secret values are resolved by the platform and injected only
into the transport request.

### 11.3 Generic interpreter

One `ProtocolInterpreter` owns:

1. compile-time validation of the declarative contract;
2. request rendering from a restricted mapping model;
3. transport invocation through `SubmissionTransport`;
4. response decoding and bounded path extraction;
5. status normalization;
6. typed `EvaluatorFeedback` creation;
7. oracle polling and deadline handling;
8. raw request/response artifact capture with secret redaction.

The same interpreter handles benchmark, CTF, API, fuzz and future competition
adapters. No branch may exist for a benchmark or challenge name.

### 11.4 Transport plugin boundary

An executable plugin is allowed only when the protocol cannot be represented by
the declarative contract, for example:

- gRPC/WebSocket-only submission;
- signed proprietary protocol;
- platform SDK-managed sandbox;
- non-HTTP transport supplied by an MCP tool.

The plugin implements only one of:

```text
ChallengeSource
SubmissionTransport
OracleTransport
AttachmentFetcher
```

It returns normalized protocol data and cannot modify Kernel, Judge, settlement
or model-command parsing. A plugin without golden contract fixtures is not
releasable.

### 11.5 Evaluator feedback path

Every submission attempt produces:

- immutable raw request/response artifact;
- bounded redacted preview;
- normalized `EvaluatorFeedback`;
- `evaluator.feedback` event;
- model-visible feedback observation;
- provenance linking adapter version, contract hash, transport and timestamp.

The model may revise its solution after rejected or actionable feedback.
Pending/unreachable responses are not success and cannot terminate as accepted.

### 11.6 Adapter conformance suite

No adapter is accepted from a single happy-path submission. Required fixtures:

- nested and flat JSON verdicts;
- text or HTML verdicts with explicit bounded extraction;
- status-code-only verdicts;
- header-carried verdicts;
- form and multipart submissions;
- asynchronous pending then accepted/rejected oracle;
- pending timeout, transport failure and malformed response;
- non-2xx response with evaluator feedback body;
- arbitrary unfamiliar field names supplied only through adapter data;
- secret/header redaction;
- repeated submission idempotency;
- one neutral fake benchmark added with YAML + fixtures only.

Mapping functions and extraction paths are fuzzed to reject crashes, unbounded
regex or invalid feedback shapes.

### 11.7 Current-to-target refactor

Current `SubmissionContract`, `EvaluatorResponseContract` and `AdapterEvaluator`
are a useful first slice but still center JSON path lookups and fixed HTTP
semantics. They will be evolved, not replaced by benchmark-specific adapters:

- contracts gain generic request/response encoding and mapping descriptors;
- `AdapterEvaluator` delegates to `ProtocolInterpreter`;
- adapter registry compiles and hashes every contract;
- transport plugins remain opt-in and isolated;
- the existing evaluator/no-false-success tests remain mandatory.

## 12. Model Context, Cache and Memory

Mandatory context layout:

```text
stable prefix:
  kernel rules
  task objective + adapter contract
  outcome kind + success conditions + official-submission requirement
  core tool protocol
  stable capability manifest index

append-only tail:
  recent observations
  evidence pointers
  capability health
  active pack additions
  evaluator feedback
  budget/deadline state
```

Rules:

- inactive capability schemas are loaded only after activation;
- observations retain bounded excerpts plus artifact pointers;
- model context never contains artifact/evidence/observation IDs as required
  user-maintained handles;
- compact exceptional state from stable roots, not by rewriting history;
- cache target remains `>=90%` for the Host/model loop where provider supports
  prefix caching;
- memory/knowledge are optional and never required for portable execution.

## 13. Failure, Retry and Recovery

All failures are typed:

- invalid model action;
- unavailable capability;
- unavailable provider;
- scope/policy denial;
- approval pending/rejected;
- timeout/transport/tool crash;
- evaluator pending/rejected/unreachable;
- protocol/provider failure;
- cancellation/deadline;
- cleanup unverified.

Retry policy:

- model protocol repair is bounded and feedback-driven;
- read-only provider fallback is allowed only inside the declared chain;
- mutation fallback is forbidden after a possible target effect;
- transient remote failures use bounded backoff and idempotency keys;
- resume loads events, checkpoint, active manifests, observations, approvals and
  cleanup debt before selecting the next action;
- exhausted budget/deadline is reported honestly.

## 14. Security and Isolation

- scope checks use complete target values, including scheme-less host:port/path;
- evaluator/oracle endpoints are separately authorized;
- secrets enter through environment/secret provider and never model context;
- remote MCP tools are approved and scoped like native capabilities;
- providers report effect class before execution;
- mutations require baseline, compensating action and post-readback before
  cleanup is considered complete;
- session workspaces cannot escape artifact/workspace roots;
- logs redact credentials and model keys;
- competition containers default to least privilege and no external network
  unless explicitly authorized.

## 15. Packaging and Deployment Modes

### Local Full

Control plane + UI + SQLite/PostgreSQL + full local providers.

### Container Portable

Single-process CLI, SQLite, artifact volume, Python/curl/openssl core tools,
optional domain layers, no UI/PostgreSQL/Docker dependency.

### Platform Sandbox / MCP-only

Thin model/state/report orchestrator; shell/browser/binary/evaluator provided by
platform API or MCP. Missing capabilities are observations and may produce a
truthful partial result.

### Self-hosted API

The same core runs behind a solve endpoint; challenge target and evaluator are
compiled from an adapter.

## 16. Proposed Code Organization

| Responsibility | Existing owner | Target additions |
| --- | --- | --- |
| contracts | `packages/contracts/netsec_runtime_v3_contracts` | manifest/session/retention fields only if contracts require them |
| kernel | `agent/kernel/kernel.py` | no domain logic; consume capability/observation ports |
| tool runtime | `agent/runtime/tool_runtime.py` | provider-neutral execution; scope/effect/cleanup |
| capability packs | `agent/tools/capability_packs.py` | manifest validation, activation, provenance |
| domain handlers | `agent/tools/domain_packs.py`, `external_domain_tools.py` | domain blocks only |
| provider adapters | `agent/providers/providers.py` | local/container/platform/MCP/Python/QuickJS |
| environment | `services/execution/netsec_execution_service/{profiles,adapters}.py` | profile resolution and adapter selection |
| adapters/evaluator | `services/control_plane/netsec_control_plane/runtime_v3_adapters.py` | declarative submission/oracle response schemas |
| product manager | `services/control_plane/netsec_control_plane/runtime_v3_execution.py` | orchestration only, no domain branches |
| headless | `services/cli/netsec_runtime_v3_cli/` | ChallengeSession, deadline/cancel/artifacts/multi-run support |
| evidence/report | `agent/verification/evidence.py`, `reporting.py` | canonical evidence and report provenance |

New implementation must remain behind the ownership limits in
`21-runtime-architecture-map.md`.

## 17. Implementation Slices

### P3.0 Manifest and provenance — implemented

- manifest hash/version/owner/source/dependencies;
- duplicate/cycle/missing-dependency rejection;
- search provenance and dependency-closure activation.

Exit tests: manifest contract tests and search restoration.

### P3.0A Agent capability surface — implemented

This slice must land before more provider/domain handlers.

Deliver:

- versioned `AgentProfileSpec` with role, domain scope, prompt-policy reference,
  skill references, tool-access policy, context policy, delegation policy and
  memory policy;
- versioned `SkillManifest` with semantic trigger/description metadata and
  on-demand resource references;
- a compiler from adapter/task data to model-visible role and skill projection;
- generic context assembly for role brief, selected Skills, tool semantics and
  task outcome requirements;
- generic reflection/delegation hooks without fixed tool sequences;
- provenance and compatibility tests for profiles and Skills.

The profile may guide behavior but cannot encode a benchmark/target-specific
workflow or bypass the model's action choice.

Exit tests:

- same kernel runs two profiles with different domain behavior from data only;
- a new Skill changes available methodology without a kernel patch;
- profile/Skill data cannot introduce a target-specific tool sequence;
- stable-prefix identity changes when profile/Skill versions change;
- unavailable Skill/provider is a typed observation, not a crash.

Implemented:

- `AgentProfileSpec`, `SkillManifest`, tool/context/memory/delegation policies;
- deterministic profile/Skill hashes;
- Skill reference availability validation;
- model-visible role/Skill projection;
- profile tool-policy filtering in both context and kernel;
- profile context/memory limits;
- adapter compilation with embedded profile and Skill data;
- no-workflow metadata guards and tests.
- generic `reflect` and `delegate` semantic actions in the model-visible action
  protocol;
- append-only reflection observations with bounded workboard projection for
  contradictions and revised hypotheses;
- a generic `DelegationPort` with profile role, depth, attempt-count and
  per-child step-budget enforcement;
- typed policy/unavailable/provider outcomes for delegation, and no replay of a
  delegation with an unknown post-recovery outcome;
- an on-demand control-plane adapter from approved `NetSecSkill` records to
  versioned V3 manifests, preserving body hash, path, status and provenance
  while keeping the portable runtime independent of the registry;
- cross-profile golden replay using one kernel and scripted model with two role,
  Skill and capability profiles supplied as data.

Initial verification:

- all Runtime V3 tests `368 passed`;
- guard, docs layout, plan contract, requirement ledger and architecture `229 passed`;
- profile/context/execution/kernel/task-adapter focused suite `76 passed`.

The slice is complete only while its focused tests, all Runtime V3 tests, guard,
clean release and holdout gates remain green. Provider and domain expansion
starts in P3.1; it must not modify this surface to fit a named target.

### P3.1 Provider matrix — implemented

Preceded by P3.0A below. Provider work starts only after agent-facing contracts
exist, so providers are added to a stable capability surface rather than driving
the architecture.

Implement:

- fake local/container/platform/MCP/Python/QuickJS providers;
- missing-handler and missing-binary observations;
- read-only fallback vs mutation no-fallback;
- capability health projection and restoration.

Implemented semantics:

- the same semantic capability executes through fake native, container,
  platform-API, remote-MCP, Python-runtime and QuickJS-runtime providers;
- environment provider claims and capability provider chains reject unknown,
  empty or duplicate values at contract validation;
- preflight advances past a locally unavailable binary to a remote/container or
  other provider that owns its own dependency verification;
- `unavailable` capabilities remain as bounded health guidance but are removed
  from both active capability IDs and model tool schemas;
- provider health is deterministically recomputed after resume;
- `allow_provider_fallback=false` prevents read-only fallback, while mutation or
  external-effect capabilities never fall back after a possible effect;
- provider attempts remain visible in the normalized observation payload.

### P3.2 Dynamic catalog — implemented

Implement:

- installed/ceiling/active set invariants;
- activation/deactivation with dependency closure;
- stable-prefix cache behavior under activation;
- context-tail observation and resume restoration.

Implemented semantics:

- the catalog enforces `active_pack_ids ⊆ allowed_pack_ids ⊆ installed_pack_ids`
  and rejects unknown allowed/initial packs before execution;
- activation tracks explicit root packs and recomputes the full dependency
  closure atomically;
- deactivation removes a root and prunes only dependencies no longer required by
  another active root; trying to remove a dependency still required by an active
  root fails closed without partial state mutation;
- a task's deactivated initial pack is not silently reactivated during later
  context projection;
- activation/deactivation observations restore in event order on resume;
- activation updates only the provider-native active-capability tool definitions
  and the cacheable professional-command segment while the immutable task
  stable-prefix hash remains unchanged; per-turn health stays in the volatile
  tail.

### P3.3 Domain packs — implemented

Complete vertical slices in order:

1. web/API;
2. generic exec/whitebox;
3. crypto;
4. binary/RE;
5. forensics;
6. CTF;
7. host/AD.

Each slice first designs the agent-facing capability surface:

- role brief and mission behavior;
- on-demand Skill/knowledge methodology;
- professional tool descriptions and schemas;
- context facts and memory policy;
- evaluator/feedback behavior and reflection expectations;
- only then, provider handlers and executable wrappers.

Each slice needs a real toy task, provider matrix, evidence path, Judge path,
terminal path and capability-floor test. A new static workflow branch is a
failed slice even if the toy task passes.

Implemented agent-facing slices:

- `configs/runtime-v3/domain-agents.yaml` defines role, mission, Skill,
  tool-policy, context/reflection and memory data for web, API, whitebox,
  cryptography, reverse, forensics, CTF and host;
- profiles and Skills are versioned/hash-bound and selected only when the task or
  adapter did not already provide their own surface;
- domain surface data records its expected capability-pack association but does
  not override task/adapter/environment pack selection and never chooses tools,
  payloads or stages;
- every slice has a capability-floor assertion that its expected role, Skill and
  real pack capability are model-visible;
- the existing real provider holdouts execute all eight domain fixtures through
  the same AgentKernel, ToolRuntime, evidence ledger, Judge and terminal/report
  chain;
- control-plane and headless surfaces share one domain profile registry, and the
  portable bundle includes that config;
- portable Runtime remains functional when the domain profile config is absent.

### P3.4 ChallengeSession — implemented

Implement session lifecycle, deadlines, cancellation, isolation, cleanup,
artifact/log retention, multi-run scheduling and restart recovery in the
headless runtime.

Implemented semantics:

- `ChallengeSessionManager` schedules a bounded number of full
  `HeadlessRunner`/`AgentKernel` executions;
- every session has a durable manifest and isolated SQLite, artifact and
  workspace roots;
- queued and running sessions support cooperative cancellation through the
  kernel terminal control path;
- production sessions execute in a killable child process so blocked providers
  cannot exceed the wall deadline;
- wall-time limits produce a truthful failed session lifecycle when exceeded;
- terminal success, partial, failure and cancellation all pass through the
  configured workspace/artifact/database retention policy;
- restart recovery resubmits queued/running manifests, never terminal sessions,
  preserves pre-restart cancellation intent, and fails unavailable sources;
- secret values are reloaded from the challenge source and never persisted in
  the session manifest.

### P3.5 Adapter/oracle — implemented

Implement:

- adapter schema validation and versioning;
- evaluator/oracle feedback into model context;
- pending/deadline/rejected/unreachable behavior;
- adapter-only extension test using an unseen local fake benchmark.

Implemented semantics:

- adapter/response schemas, schema versions and duplicate IDs fail at the data
  boundary;
- HTTP 200 without an explicit official status no longer means acceptance;
  HTTP-only acceptance requires a contract opt-in;
- accepted/pending/rejected vocabularies cannot overlap;
- rejected and unreachable feedback reaches the next model turn through a DTO
  stripped of internal observation/artifact handles;
- pending pauses through evaluator authority;
- oracle requests are capped by the remaining poll deadline, deadline expiry is
  pending, and oracle HTTP errors are unreachable even if the body resembles an
  acceptance;
- an unseen fake benchmark reaches official acceptance with adapter data and
  transport only, without Kernel/Judge/settlement edits.
- request encodings include JSON, form, multipart, raw text and raw bytes;
- response mapping supports nested JSON paths, JSON Pointer, bounded regex,
  header-carried values and text/HTML bodies;

### P3.6 Portable packaging — implemented

Implement:

- deterministic portable image/package;
- SQLite/artifact-only startup;
- MCP/platform provider mode;
- image size/dependency manifest;
- no UI/PostgreSQL/Kali-only binary assumption.

Implemented semantics:

- a deterministic normalized tar/gzip builder emits a minimal portable archive;
- the archive contains only V3 contracts, the Runtime V3 kernel/provider core,
  the headless CLI, environment profiles, entrypoint and Dockerfile;
- `PORTABLE_MANIFEST.json` records dependencies, exclusions, modes, size budget
  and per-file hashes;
- two clean builds from identical sources are byte-identical and remain below
  the 8 MiB compressed budget;
- portable dependency versions are pinned exactly in both manifest and image;
- extraction and CLI execution are tested from outside the repository using
  SQLite/artifacts only;
- platform-sandbox plus remote-MCP capability execution is tested from the
  extracted package;
- Web UI, control-plane/PostgreSQL runtime, full Kali and the Skills library are
  absent and are not import dependencies.

### P3.7 Competition harness — implemented

Implement:

- task read/parse;
- target and attachment discovery;
- solve loop;
- flag/solution extraction;
- evaluator submission and feedback;
- exit code/result/report/artifact collection.

Implemented semantics:

- a declarative competition manifest supplies prompt, optional target, a local
  headless challenge template, attachments and a bounded extraction mode;
- attachments are traversal-checked, durably staged and copied into the isolated
  session workspace; seed mappings persist for restart recovery;
- the prompt/target are projected into the challenge and the normal
  ChallengeSessionManager/HeadlessRunner/AgentKernel path executes the task;
- official evaluator acceptance remains final authority; model-answer and regex
  extraction cannot convert rejected official results into success;
- answer, exit code, SQLite/result/report paths, artifacts and attachments are
  returned in one normalized competition result;
- the portable CLI exposes `netsec competition --task ...` and uses the same
  session exit/result semantics;
- unseen challenge IDs work as data; no competition name enters Kernel/Judge/
  settlement or command parsing.
- durable hydration/attachment staging is cleaned after terminal result
  extraction while retained session artifacts remain available.

Cyber Arena, TSecBench and future benchmark adapters use this harness through
task adapter data. No competition name enters kernel or Host contracts.

### P3.8 Acceptance — passed

Phase 3 is complete only after P3.0-P3.7 exit gates, clean release, holdout and
unseen challenge tests pass.

Acceptance evidence is fixed in
`tests/fixtures/runtime-v3/phase3-acceptance.json` and
`docs/runtime-v3-contracts/27-phase-3-acceptance.md`. The release-candidate code
is `380b3e180ff44841def96de7f54df187156011df`; all P3.0A-P3.7 tags, release,
replay, frontend, holdout, requirement-ledger, unseen adapter/competition and
portable-package gates passed without a live run.

## 18. Test Matrix

| Layer | Required cases |
| --- | --- |
| manifest | hash stability, duplicate identity, dependency cycle, provenance |
| environment | local/container/platform/MCP/hybrid capability reports |
| providers | missing handler, missing binary, timeout, fallback, no-mutation fallback |
| discovery | initial catalog, dynamic activation, ceiling denial, restore |
| context | stable prefix, append-only tail, inactive schema omission, cache target |
| domain | at least one toy task per domain through the same kernel |
| evidence | evidence-bound claim and accepted finding identity |
| evaluator | accepted/rejected/pending/unreachable and exact official verdict |
| recovery | restart, expired lease, resume, cancellation, deadline, cleanup debt |
| portability | no UI/PostgreSQL/Docker/Kali-only dependency in container mode |
| adapter | unseen fake benchmark added without kernel/Judge/settlement edits |
| routing | no benchmark/domain-specific branch in generic runtime |
| package | reproducible build, version manifest and same-package smoke run |

## 19. Exit Criteria

Phase 3 passes only when:

1. every slice has contract, fail-first, fake-provider and held-out evidence;
2. `capability.search` and activation are dynamic and restorable;
3. seven domain packs run through one AgentKernel/ToolRuntime/Judge/report chain;
4. unseen adapter/challenge runs without kernel/Judge/settlement/command-parser
   edits;
5. missing capability/provider returns a typed observation and never crashes;
6. cache/turn/cost metrics satisfy the frozen ratchet;
7. clean release and holdout pass;
8. portable CLI runs from one prompt/file to a truthful terminal result;
9. no benchmark/target-specific literals exist in generic runtime;
10. implementation and requirement ledger evidence are updated.

## 20. Immediate Next Slice

After this design is accepted, implement P3.0A Agent capability surface before
adding more providers or domain tools. The first deliverables are versioned
profile/Skill contracts, role/context projection, generic delegation/reflection
hooks and their no-workflow guards. P3.1 provider matrix follows on that stable
surface. No live contest run is allowed to substitute for those gates.
