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

Provider resolution requires both an advertised provider and a registered
handler. An environment claim without a handler is skipped. For read-only
capabilities, timeout/transport failures may advance to the next provider. For
mutating capabilities, a provider failure may already have changed target state,
so fallback is forbidden; the run records the error and requires readback or
cleanup instead of blindly repeating the operation elsewhere.

