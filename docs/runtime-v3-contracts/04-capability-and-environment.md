# Capability and Execution Environment

## Environment

```
ExecutionEnvironment
  environment_id, kind
  workspace, filesystem_policy, network_policy
  supports_shell/browser/binary_execution/long_running_process
  persistent_workspace, limits
```

Kinds: local VM, container, platform sandbox, remote MCP, hybrid.

Agent core never assumes a Kali path or local binary. A capability declares an
ordered provider chain such as:

```
native_process -> platform_api -> remote_mcp -> python_runtime
```

## Capability descriptor

Required:

- stable capability ID;
- domains and description;
- input schema;
- observation/artifact output kinds;
- effect class;
- scope requirement;
- risk, timeout and cost;
- provider chain;
- cleanup support.

Missing providers produce a capability-unavailable observation. Tool bootstrap
occurs outside the solve loop. Packaging is system-first and does not copy the
complete development Kali.

Capability input schemas are executable authority, not prompt decoration. The
platform validates required fields and types, rejects undeclared legacy fields,
and treats competing target aliases as invalid even for open JSON-Schema
providers. Target resolution uses only the capability's declared target field,
and the provider consumes that same field. A model cannot authorize one target
argument while another handler reads a different one.
Policy decisions return a canonical target (case-folded host, normalized default
port and normalized path) so equivalent URL spellings share one baseline,
readback and evidence identity. A provider response cannot replace the
policy-normalized target with a different target string.

Workspace paths and persisted artifact references are different namespaces.
Project material `workspace_path` values and local files are read with
`whitebox.file.read` or a domain capability that accepts a workspace path.
`artifact.read.ref` accepts only a persisted `artifact_id` shown in
`evidence_pointers` or `artifact_refs`; a workspace path is invalid there.
`whitebox.file.read` reads one file and returns a structured directory error for
directory inputs; callers use a directory-aware capability for trees or archives.
These distinctions must be stated identically in the capability descriptor,
model-visible schema and dynamic context guidance.

The platform prepares one standard top-level layout in every Task workspace
before staging it to a remote runner:

- `inputs/`: platform-frozen project material snapshots;
- `work/`: disposable scripts, downloads and exploratory scratch files;
- `artifacts/`: durable structured outputs and files referenced by evidence;
- `reports/`: human-facing Markdown reports and delivery notes.

Declarative task-package files remain at the workspace-relative paths declared by the installed
manifest so task entry points keep working; they, like `inputs/`, are read-only input and are not
moved just to make the tree look uniform. The same layout and ownership rule is stated in model
guidance and capability descriptors.

For every substantive task marked `require_user_reports`, the Agent writes paired user-facing
deliverables `reports/<semantic-kebab-name>.zh-CN.md` and
`reports/<semantic-kebab-name>.en-US.md` before `submit_solution` or `finish`.
Both files are complete, domain-appropriate reports (CTF write-up, vulnerability assessment,
reverse/forensic analysis, recon/OSINT, or general analysis), not internal run logs. They must
exclude platform entity IDs, evidence/observation/artifact IDs, report hashes, workspace absolute
paths, raw stdout/bytes and internal runner terminology. Internal provenance stays in the platform
projection and JSON technical export.
When either required language is missing, has zero bytes or exceeds the bounded report size, the
Kernel records a `completion_blocked` observation and refuses to call the evaluator or enter a
terminal finish state until the Agent writes both reports.
Capability-generated outputs use
`artifacts/<domain>/<capability>/<semantic-name>-<digest>.<ext>` with ASCII
lowercase kebab-case components. They do not use random UUID filenames or
mix corpora, scripts and executable tool installs with run outputs. Raw large
tool output is stored in the platform artifact store and summarized for model
context, evidence cards and reports; summary prose never copies unbounded
stdout, Python `b'...'` representation or encoded blobs.
Host filesystem realization of the content-addressed store uses Windows
extended-length paths where needed, while logical artifact IDs and
`artifact://` URIs remain unchanged. A deep workspace/session path therefore
cannot turn a valid tool result into a failed artifact publication and erase its
model-visible `artifact_ref`.
If publication still fails after a capability executed, the Runtime records a
non-retryable `tool_crashed` observation rather than misclassifying the OSError
as retryable provider transport. Side-effect uncertainty follows the
capability's authoritative effect class, so a read-only failure remains
read-only while a mutating/external failure stays cleanup-relevant.

A workspace-only task has no network target and therefore no synthetic scope.
`shell.exec`, `python.execute` and other scope-free capabilities use the
`workspace://` lifecycle for local effects; they must not be charged against a
project root that the Run did not select. File-reading capabilities return an
`invalid_argument` observation when given a directory path and name the
directory-indexing capability to use instead. Missing files, malformed inline
data and out-of-range numeric arguments follow the same typed invalid-input
boundary rather than surfacing as provider crashes.

HTTP target authority includes the wire-level `Host` authority. A supplied
`Host` header must resolve to the exact scheme-normalized authority of the
authorized request URL; duplicate or mismatched `Host` headers fail as invalid
arguments before the transport is invoked. A request URL cannot authorize one
host while sending an incompatible virtual-host header.

Static `effect_class` is the safe default. A capability may declare an
argument-driven `effect_policy`; for example, HTTP safe methods are read-only
while write or unknown methods are external side effects. Invalid effect policy
data fails closed as `external_side_effect`.

`timeout_seconds` is a platform-enforced ceiling. A requested per-call timeout
may shorten it but cannot extend it; process, HTTP, persistent shell, browser
and production MCP adapters consume the remaining platform deadline. Raw output
is bounded while being read rather than buffered without limit and truncated
afterwards.

## Environment profiles

`configs/runtime-v3/environment-profiles.yaml` defines named deployment
profiles. The checked-in profiles cover `kali-full`, `container-portable`,
`competition-sandbox`, and `mcp-only`. A profile declares the environment kind,
supported execution facilities, providers, and an `allowed_packs` catalog.

`allowed_packs` is an authorization ceiling, not the active task set. A task
starts with only its request/adapter pack set, or the deterministic task-type
default, after that set is intersected with the profile ceiling. Other allowed
packs remain discoverable through `capability.search` and can be activated for
later steps. A pack outside the ceiling cannot be selected, searched or restored
from an old observation.

This separation prevents `kali-full` from dumping every reviewed tool into the
initial model context while still allowing a run to discover the capability it
needs. Explicitly requesting a pack outside the environment ceiling fails
closed.

The checked-in `kali-full` profile explicitly sets `approval_policy: auto`
because it is an operator-owned local VM with an explicit engagement scope and
tenancy boundary. That declaration is a deployment-policy property, not a
Kernel shortcut: untrusted or multi-tenant environments must use a container or
platform-enforced profile, and otherwise retain `manual` approval. A profile
that omits the field fails closed to `manual`.

Task type and Agent profile never filter the executable catalog. They provide
role guidance, Skills, reflection/context policy and report classification only.
The task's declared pack set intersected with the environment ceiling is the one
catalog authority.

Raw shell/process capabilities require the execution environment to declare a
trust boundary (`operator_trusted`, `container_policy` or `platform_policy`).
Without that declaration they fail closed. `operator_trusted` is an explicit
operator-controlled VM trust mode; competitions and untrusted/multi-tenant use
must select a container or platform-enforced environment rather than treating
the local Kali as an implicit sandbox.

Local, persistent and interactive child processes inherit a filtered host
environment. Credential-like names such as API keys, access keys, tokens,
passwords, secrets and credentials are not inherited; an explicit provider
environment may add only the values that provider is authorized to inject.
Platform model-provider credentials therefore do not become ambient tool input.

## Live context policy

When `agent_profile.target_context=live`, ToolRuntime applies the frozen
`TaskSpec.live_context_policy` after declared scope authorization and before
baseline capture, approval, handler execution or mutation recording. A live task
without an explicit policy receives a frozen conservative default: active
read-only mutation mode, blocked raw execution, GET/HEAD/OPTIONS methods and no
authenticated testing.

The policy is evaluated in this order:

1. policy status and absolute UTC time window;
2. optional policy allow scope (intersected with the Run scope), including project
   root-domain expansion to exact apex plus subdomain wildcard;
3. case-insensitive bounded regex `denied_patterns` on the normalized target;
4. declared HTTP method when the native schema or `effect_policy` exposes one;
5. conservative destructive score versus `destructive_max_score`;
6. credential/cookie/auth-bearing native arguments versus `allow_authenticated`;
7. `raw_execution_mode` for capabilities advertising `raw_execution`, without
   trusting a CLI basename classifier;
8. `mutation_mode` for non-raw side effects.

`approval_required` forces operator approval and cannot be overridden by the
environment's `approval_policy=auto`. `authorized` records a
`platform_policy` approval bound to target, action hash, scope hash and live
policy digest. `read_only` blocks non-read-only effects. Live execution always
retains scope/RoE checks, baseline, compensating rollback, same-path readback,
explicit deny and environment trust boundaries.

For a live `EffectClass.MUTATING` capability, absence of cleanup support is a
policy denial before execution. Raw execution modes are `blocked`,
`approval_required` and `authorized`; they are explicit operator policy, never
inferred from shell text.

`shell.exec`, `exec.process.run` and `host.process.run` always route through the
execution-environment process runner. They do not silently fall back to a Host
shell when a container runner is unavailable. The conservative effect class for
free-form shell is `external_side_effect`; the platform does not parse command
text to infer a weaker effect.

### Container execution

The runtime supports two container boundary modes under
`limits.container.mode`:

- `current`: the Agent process itself is already inside the submitted container.
  It uses the local process runner inside that boundary. This is the portable
  competition mode and is paired with `approval_policy: auto` only because the
  outer platform owns isolation.
- `docker`: the control plane launches a separate per-command or persistent tool
  container with Docker/Podman-compatible arguments. The run workspace is the
  only writable bind mount; the image root filesystem is read-only; Linux
  capabilities are dropped; `no-new-privileges`, PID/memory/CPU limits and a
  bounded `/tmp` tmpfs are applied. Host environment variables are not inherited
  unless their names appear in the explicit `env_allowlist`.

For `docker` mode the image and engine must be declared. Missing configuration or
an unavailable engine produces capability-unavailable observations rather than a
Host fallback. The mount source must be in a path shared with the container
engine; deployments should keep it under the configured runtime workspace.

Container/current mode does not imply that the development Kali is the submission
environment. The outer competition container, its network and its mounted
workspace remain the isolation authority.

### Ephemeral competition target boundary

`competition-isolated` is the only checked-in profile eligible for
`target_lifecycle: ephemeral`. It uses `container.mode=docker`, an isolated
network policy, a container-owned workspace and no browser process on the Host.
`kali-full`, remote shell and the `current` container mode cannot authorize
ephemeral lifecycle semantics.

The platform manager creates a deterministic per-Run internal Docker network and
target container, verifies the inspected container configuration before exposing
the endpoint, and connects the tool container to that same internal network. The
target has a read-only root filesystem, no host/volume mounts, no Docker socket,
no host environment inheritance, dropped capabilities, `no-new-privileges` and
bounded memory/CPU/PID/tmpfs limits. Disposal requires both container and
network inspect to report absence.

Healthy TCP/HTTP probing may use the same internal network when the Host cannot
route directly to the container-private address (for example Docker Desktop on
Windows). The fallback launches a one-shot, no-mount, read-only, `CAP_DROP ALL`,
`no-new-privileges`, resource-bounded probe from the fixed
`netsec-runtime-v3-sandbox:latest` image. The probe image is referenced with
`--pull=never`, receives only the target address/protocol/path, and is removed
after success or timeout. This does not publish target ports on a Host interface
and does not widen the target network.

Detached `docker run` timeout is recoverable only by inspecting the deterministic
container name across a bounded visibility window and adopting a running
container whose complete signature, labels, generation, network and security
fields still pass the normal verification. Network creation follows the same
idempotent semantics: inspect/verify an already-visible Run-owned network before
bounded create retries. Container cleanup uses bounded separate kill/removal
attempts and network removal retries; command success is never the cleanup
proof—both resources must still be inspected absent.
Container disposal repeats the bounded kill/remove→inspect round before giving
up; a delayed daemon stop is recovered by a later round. Persistent absence is
still required before network cleanup and before `cleanup_verified=true`.
`target.disposed` idempotency is scoped by Run, target generation and the
canonical semantic cleanup proof (excluding observation time and human summary).
The same proof retried later resolves the existing event; a materially different
proof for the same generation is recorded as a distinct auditable event rather
than colliding with an older event or blocking terminal settlement. A legacy
generation-only disposal key may not make a later verified cancellation fail.

For an ephemeral target action, ToolRuntime still records scope, effect class,
evidence and possible side effects, but assigns cleanup authority to the
platform Run boundary. Persistent targets keep per-action baseline, mutation,
rollback and same-target readback semantics without exception.

### Resource scope

Cloud, Kubernetes and other non-network resource capabilities use
`scope_type: resource` with `resource_scope_targets` declared on the task or
adapter. Authorization is exact or hierarchical prefix match, for example
`aws:account:123...` authorizes a child role/resource below that account and
denies another account. Empty resource scope denies all resource capabilities.

This prevents Cloud/K8s tools from borrowing an unrelated URL scope or running
without an explicit account/cluster boundary. The model receives the semantic
resource value; internal obligation, settlement and finding identifiers remain
platform-owned.

Network scope also accepts explicit CIDR ranges and `*.` wildcard domains for
recon tasks. CIDR authorization checks the parsed IP address against the full
network and allows an explicit candidate port; nested CIDRs are allowed only
when contained by the authorized network. Wildcard authorization covers
subdomains at any depth but never the apex domain or a suffix-confusion host.
Ordinary exact scopes retain their original scheme/host/port/path semantics.

## Preflight

Before model action selection, the runtime emits one typed preflight row per
active capability. Preflight verifies:

- the selected provider is advertised by the environment;
- a handler exists for that provider;
- a required local binary is discoverable through `PATH`, unless the capability
  runs behind an explicitly configured remote capability worker.

Providers whose filesystem/runtime is not the Host filesystem (container,
platform API, remote MCP and QuickJS runtime) return `unverified` for
binary-dependent capabilities and own the final dependency check. Host-owned
providers return `unavailable` for missing binaries, allowing preflight to
advance to the next viable provider in the declared chain. The rows are projected into `ContextWorkboard.capability_health`,
model guidance and the volatile current-state tail. Unavailable capabilities are
removed from the active model-facing capability list; the reason remains visible
as an actionable observation instead of crashing the run.

Remote SSH execution maps the local task workspace to
`remote_shell.remote_workspace` (default `/workspace`). Relative task paths and
absolute Host paths inside the task workspace become remote-relative paths;
paths outside the mapped workspace fail closed. The model never needs to learn a
runner-specific path convention.

Remote-shell environments do not execute workspace-scoped `python_runtime`
handlers on the Host by default. Setting `remote_shell.capability_worker: true`
explicitly declares that the selected remote VM has the same Runtime V3 package
installed under `remote_shell.python_binary` (default `python3`). The provider
then invokes `python -m agent.tools.remote_capability_worker` over encrypted SSH
stdin, with the selected remote workspace as cwd, and returns one typed
observation envelope. Missing remote packages, interpreter failures, malformed
results and capability errors are returned as structured blocked/error
observations; they never fall back to the control-plane Host or to a different
provider. Without this explicit opt-in, workspace-scoped Python capabilities
remain unavailable in remote-shell environments while generic `python.execute`,
shell and external CLI execution continue through the selected runner.

Remote browser execution has a separate explicit boundary. A hybrid SSH profile may
set `supports_browser: true` only together with `remote_shell.browser_worker: true`
and `python_runtime` in `available_providers`. The control plane starts one
long-lived `agent.providers.remote_browser_worker` over encrypted SSH stdin/stdout for
the Run. Session identity, cookies, DOM state, screenshots and page contents remain
inside the remote VM across steps. Canonical authorized scope targets are transported
to the worker and enforced for navigation, subresources and WebSockets; scope-empty
states continue to deny target traffic. The worker uses the configured remote Python
interpreter and optional Playwright/Chromium installation. Missing packages, browser
launch failures, malformed protocol responses and transport loss return structured
blocked/error observations. The Host Playwright driver is never selected as a remote
fallback. Browser preflight is `unverified` for a configured remote worker because the
remote VM owns the final runtime check; an environment readiness probe can verify it
without opening a task target. `remote_shell.browser_executable` may pin an already
installed, reviewed Chromium path such as `/usr/bin/chromium`; leaving it empty uses the
remote Playwright runtime's default browser revision. The executable path is passed to
the remote worker as configuration, never as shell-interpolated command text.

Declarative task packages are copied only from one direct child of the configured
package root. Symbolic links, special files, path escape and packages above the
staging safety envelope are rejected before any content reaches the run
workspace.

Provider resolution requires both an advertised provider and a registered
handler. An environment claim without a handler is skipped. For read-only
capabilities, timeout/transport failures may advance to the next provider. For
mutating capabilities, a provider failure may already have changed target state,
so fallback is forbidden; the run records the error and requires readback or
cleanup instead of blindly repeating the operation elsewhere.

Observation-level provider errors never enable fallback implicitly. A provider
must set `provider_fallback_allowed` explicitly for a safe read-only retry.
Malformed provider observations normalize to a structured tool crash instead of
escaping the Tool Runtime boundary.

## Environment readiness

`GET /runtime-v3/operator/environment-profiles/{profile_id}/readiness` returns one
versioned projection for an execution environment. It combines process-boundary
construction, browser runtime state, optional remote Python capability worker state,
and capability preflight counts/issues. `probe=true` performs only bounded readiness
work: a no-op process command, a real Chromium launch/close, or an import check of the
remote capability worker. A normal catalog read does not start a remote worker.

Each check is `available`, `unverified`, `unavailable` or `disabled`. Overall state is
`blocked` when a required check is unavailable, `unverified` when live confirmation is
still required, `degraded` when optional checks or preflighted capabilities are
unavailable, and `ready` only when required checks are available and no capability
preflight failure remains. This projection is read-only and never manufactures a
placeholder browser or successful process result.

