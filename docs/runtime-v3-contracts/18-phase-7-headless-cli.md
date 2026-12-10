# Phase 7: Headless CLI and Packaged Agent

Authority: root `最终改进方案.md`, Phase 7.

## Command

```
netsec run --task challenge.yaml
```

The command has no Web or PostgreSQL dependency. It writes one SQLite V3
EventStore and one artifact volume, then emits a structured JSON result.

## Challenge contract

A challenge file declares:

- TaskAdapterSpec;
- provider/plugin selection;
- optional secret environment file;
- optional MCP/tool injection;
- run ID and filesystem locations;
- step and wall-clock limits.

Secrets are injected into the provider bundle only and never copied into TaskSpec,
prompt context, structured results or reports.

## Modes

- `local_full`: existing environment/tool adapters;
- `container_portable`: same CLI, SQLite and minimal filesystem;
- `platform_sandbox`/`remote_mcp`: provider bundle supplies remote capabilities.

## Exit codes

- 0: succeeded;
- 2: invalid configuration;
- 10: paused or truthful partial;
- 20: failed/cancelled;
- 30: infrastructure blocked before a run was created.

## Frontend compatibility

The emitted database is the same RuntimeV3SQLiteStore consumed by the Phase 6
API. Artifact/report paths are explicit and result JSON carries `run_id`.

## Exit gate

Phase 7 is `passed` only when a single challenge file completes through the CLI
without Web services, the result is readable through the V3 API projection,
limits and exit codes are tested, provider recovery is exercised, secrets remain
redacted, and package/container smoke checks pass.
