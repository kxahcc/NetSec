# H5.2 Live Context Policy, Change Control and Sustained Composition

Status: implementation contract for H5.2 (R1 Harness core).  
Authority: `最终改进方案.md`, `agent-harness-blueprint.md` sections 4, 6.6,
`r0-design-decisions.md` D-07/D-09, `h-m3-sustained-operation-design.md`, and
`h-m3-base-tools-and-authorization-design.md`.

## 1. Purpose and non-goals

`target_context=live` identifies a real authorized business, production or cloud
environment. It is not a synonym for a long-running task and does not create a
second Agent loop. H5.2 composes existing Runtime V3 authorities:

```text
Project/RoE + risk mode
  -> frozen LiveContextPolicy
  -> TaskSpec + every child AgentInstance
  -> PolicyEngine scope + ToolRuntime effect/approval/cleanup gates
  -> normal AgentKernel / Run events / Judge / report
  -> optional Sustained Operation chain of bounded Runs
```

The model still owns target exploration, mechanism selection and tool choice.
The platform owns authorization, time windows, mutation mode, approval binding,
baseline/compensating rollback/readback, destination scope and truthful
settlement. No live-name, DVWA, CVE, benchmark or command-specific branches are
added to the Kernel.

Canary/OOB capability controls are not added to the V3 policy yet because the V3
capability catalog does not yet expose equivalent first-class providers. They
remain a capability-expansion item rather than dead configuration fields.

## 2. LiveContextPolicy contract

`LiveContextPolicy` is a versioned, immutable V3 contract carried by
`TaskSpec.live_context_policy` (and optional `TaskAdapterSpec` declarations):

| Field | Semantics |
| --- | --- |
| `policy_id` / `project_id` | internal binding and audit provenance |
| `status` | `active / paused / expired`; non-active policy denies execution |
| `scope_targets` | optional narrower allow scope; intersected with Run scope |
| `denied_patterns` | bounded case-insensitive regex patterns matched against the normalized target and always denied |
| `allowed_http_methods` | explicit method vocabulary for capabilities that declare a method argument |
| `mutation_mode` | `read_only / approval_required / authorized` |
| `raw_execution_mode` | `blocked / approval_required / authorized` for capabilities that advertise `raw_execution` |
| `destructive_max_score` | maximum permitted platform effect score (0–4) |
| `allow_authenticated` | whether credential/cookie/auth-bearing calls are allowed |
| `time_window_start/end` | absolute authorized action window in UTC |
| `approval_ttl_seconds` | expiry bound for operator/platform approval |
| `notes` | bounded operator guidance, redacted before model context |

Defaults are fail-closed: active status, read-only mutations, blocked raw
execution, GET/HEAD/OPTIONS methods, low destructive ceiling and no
authenticated testing. A live Run created without an explicit policy uses a
frozen conservative default; it can inspect through structured read-only tools
but cannot mutate, authenticate or invoke raw shell/process execution.

`mutation_mode=authorized` does not remove scope, method, authentication,
destructive-score, baseline, compensating rollback or readback requirements. It
only means platform policy may satisfy the normal approval gate and record an
auditable `platform_policy` decision.

## 3. Effect evaluation in ToolRuntime

`evaluate_live_context` runs after argument validation and declared scope
authorization, before baseline capture, approval, handler execution or mutation
recording. For non-live Runs it is a no-op.

For live Runs it enforces:

1. policy status is `active`;
2. current UTC time is inside the configured window;
3. target is inside both Run scope and optional policy allow scope;
4. target does not match a bounded case-insensitive denied regex pattern;
5. declared HTTP method is allowed when the capability schema/effect policy
   exposes a method argument;
6. computed destructive score does not exceed `destructive_max_score`;
7. credential/cookie/auth-bearing structured arguments obey
   `allow_authenticated`;
8. read-only policy blocks non-read-only effects;
9. `raw_execution` capabilities obey `raw_execution_mode` rather than trusting a
   CLI basename classifier, and still pass the execution-environment trust
   boundary;
10. mutations have a valid approval path:
    - `read_only`: block before approval;
    - `approval_required`: operator approval is mandatory even when the
      execution environment says `approval_policy=auto`;
    - `authorized`: the platform records `approval_source=platform_policy` and
      continues only inside the validated RoE.

The policy evaluator never parses shell commands, argv sequences or tool-specific
language. Capability descriptors declare generic metadata (`raw_execution`,
`effect_policy`, `requires_authentication`, `destructive_score`) and the
evaluator consumes the native argument schema.

## 4. Baseline, change and cleanup invariants

For `target_context=live`:

- every non-read-only effect that advertises cleanup support is treated as a
  tracked change;
- a target-mutating effect that cannot support compensating cleanup is blocked
  before execution;
- the first side effect on a target requires a successful read-only baseline
  observation on that same normalized target;
- while a mutation is unresolved, another side effect is either a bound
  compensating rollback or is blocked; unrelated writes cannot overwrite it;
- completion and official submission remain blocked while mutation debt exists;
- cleanup is verified only by baseline -> mutation -> rollback -> fresh same-path
  readback event order;
- approval is bound to action hash, normalized target, risk, scope hash and live
  policy digest; an environment-level auto-approve setting cannot satisfy a
  live `approval_required` decision;
- a child AgentInstance inherits the exact parent `LiveContextPolicy`; delegation
  cannot widen or remove it.

## 5. Model-visible policy and cache behavior

The model receives a bounded `ModelVisibleLiveContext` projection containing only:

- policy status;
- allow/deny target scopes and redacted operator notes;
- allowed HTTP methods, destructive ceiling and authentication flag;
- mutation/raw-execution modes, approval TTL and time window.

Internal policy/engagement IDs and approval handles are excluded. The projection
is part of the frozen system/stable prefix, so ordinary turns and resume retain
the same prefix while policy changes require a new Run and naturally produce a
new prefix identity. Blocked actions return platform-trusted observations with
the exact deny reason, not target content or a generic failure.

## 6. Project/RoE mapping

The product integration constructs a live policy when a project Run requests
`target_context=live`:

- an active project RoE supplies scope roots, denied patterns, allowed methods,
  destructive ceiling, authentication flag, time window and notes;
- bare project root domains expand to exact apex plus subdomain wildcard for
  V3 authorization, while URLs, CIDRs, host:port values and IPs remain exact;
- project `risk_mode` selects the execution posture:
  - `safe_mode` -> read-only mutation, blocked raw execution;
  - `manual_review` -> operator-approved mutation/raw execution;
  - `open_mode` -> platform-authorized mutation/raw execution within the same
    RoE and hard cleanup boundaries;
- if an older project has no RoE record, a conservative policy is derived from
  its active scope snapshot and risk mode; it never permits raw execution by
  default.

The derived policy is frozen into the Run's TaskSpec. Restart and operation
continuation read it from durable task/event state; they do not re-query a
potentially changed RoE to silently expand an existing Run.

## 7. Single Run and Sustained Operation composition

The same policy covers both continuity modes:

- `single_run`: one bounded Run enforces policy on every tool call and carries
  approval/mutation state through event/checkpoint recovery.
- `sustained`: `SustainedOperationSpec.run_template` includes the frozen live
  policy. Each scheduled Run is a separate bounded execution with the same
  policy, scope, project/work-session and cleanup invariants. A pending mutation
  blocks continuation to the next Run until rollback and readback verify cleanup.
  Operator or platform approval resumes the same paused Run; it does not create a
  duplicate Run. Operation budget/time-window/lease fencing remains authoritative
  for scheduling.

No live-specific fields are interpreted by `SustainedOperationCoordinator`; it
continues to treat the Run template as opaque data while `RuntimeV3RunManager`
and `ToolRuntime` enforce the policy.

## 8. Module boundaries

- `packages/contracts/netsec_runtime_v3_contracts/live_context_contracts.py`:
  immutable policy and model-visible projection.
- `agent/kernel/live_context.py`: default policy, task resolution, effect decision
  and target/method/auth/score/raw-execution evaluation.
- `agent/tools/tool_runtime.py`: calls the evaluator, enforces approval/cleanup outcomes and
  records live policy provenance in observations.
- `agent/runtime/approvals.py`: adds `operator_required` so environment auto-approval cannot
  override live RoE approval.
- `agent/harness/context.py` / `agent/providers/model_runtime.py`: stable
  model-visible policy projection.
- `agent/harness/agent_instances.py`: inherits the frozen policy into child tasks.
- control-plane `runtime_v3_live_policy.py`: maps project RoE/risk mode to the
  V3 contract without moving V2 RoE logic into the portable runtime.
- `runtime_v3_execution.py`: freezes policy into TaskSpec/request, validates
  resume identity and composes with H2.3.

## 9. Required verification

Offline H5.2 gates cover:

1. conservative live defaults block mutation, raw execution and authenticated
   testing while allowing a structured in-scope read;
2. active/manual/open policies enforce target scope, denied patterns, HTTP
   methods, destructive scores, time windows and authentication;
3. environment auto-approval cannot override live `approval_required`; operator
   approval survives pause/resume;
4. authorized live mutation still requires baseline -> rollback -> same-path
   readback, and model finish cannot bypass pending cleanup;
5. raw execution is blocked/approved/authorized solely by the declared live mode;
6. child AgentInstances inherit the exact policy and cannot widen scope;
7. Project RoE + risk mode mapping is deterministic and unknown/missing RoE
   produces conservative behavior;
8. a Sustained Operation golden trace runs multiple bounded live Runs with
   approval, cleanup, continuation block and restart/recovery;
9. resume rejects a changed policy as a Run identity conflict;
10. stable-prefix policy projection is deterministic and preserves the frozen
    prefix while non-live behavior remains unchanged.
