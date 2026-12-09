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

