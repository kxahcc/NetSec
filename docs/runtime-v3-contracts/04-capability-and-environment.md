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

Static `effect_class` is the safe default. A capability may declare an
argument-driven `effect_policy`; for example, HTTP safe methods are read-only
while write or unknown methods are external side effects. Invalid effect policy
data fails closed as `external_side_effect`.

## Environment profiles

`configs/runtime-v3-environment-profiles.yaml` defines named deployment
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

## Preflight

Before model action selection, the runtime emits one typed preflight row per
active capability. Preflight verifies:

- the selected provider is advertised by the environment;
- a handler exists for that provider;
- a required local binary is discoverable through `PATH`.

Providers whose filesystem/runtime is not the Host filesystem (container,
platform API, remote MCP and QuickJS runtime) return `unverified` for
binary-dependent capabilities and own the final dependency check. Host-owned
providers return `unavailable` for missing binaries, allowing preflight to
advance to the next viable provider in the declared chain. The rows are projected into `ContextWorkboard.capability_health`,
model guidance and the volatile current-state tail. Unavailable capabilities are
removed from the active model-facing capability list; the reason remains visible
as an actionable observation instead of crashing the run.

Provider resolution requires both an advertised provider and a registered
handler. An environment claim without a handler is skipped. For read-only
capabilities, timeout/transport failures may advance to the next provider. For
mutating capabilities, a provider failure may already have changed target state,
so fallback is forbidden; the run records the error and requires readback or
cleanup instead of blindly repeating the operation elsewhere.

