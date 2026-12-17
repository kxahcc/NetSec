# Phase 7: Headless CLI and Packaged Agent

Authority: root `最终改进方案.md`, Phase 7.

## Command

```
netsec run --task challenge.yaml
netsec status --task challenge.yaml
netsec pause --task challenge.yaml
netsec resume --task challenge.yaml [--max-steps N]
netsec cancel --task challenge.yaml
```

The command has no Web or PostgreSQL dependency. It writes one SQLite V3
EventStore and one artifact volume, then emits a structured JSON result.

Portable imports are an explicit boundary: importing
`netsec_agent_framework.runtime_v3` must not load the optional V2
LangChain/LangGraph stack. Historical top-level framework exports are resolved
lazily so existing V2 imports remain compatible without contaminating the
container runtime.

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

`status` is read-only and projects the same SQLite event store. `pause` and
`cancel` write bounded run-scoped control requests consumed by the Kernel at
step boundaries; `resume` records the durable `run.resumed` transition and
rehydrates observations, evidence, artifact pointers and tool state from the
same store. Control markers live under the event-store directory and are
removed when the run reaches a non-paused terminal state.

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

The portable distribution declares its minimum runtime dependencies (`pydantic`
and `PyYAML`). Exit 30 is emitted only for filesystem or SQLite initialization
failure before `run.created`; failures while persisting result/report artifacts
after that boundary are exit 20.

## Frontend compatibility

The emitted database is the same RuntimeV3SQLiteStore consumed by the Phase 6
API. Artifact/report paths are explicit and result JSON carries `run_id`.
Container smoke therefore verifies not only CLI exit 0, but also that the same
database projects through RuntimeV3ViewModelProjector as a terminal run with a
final report.

## Exit gate

Phase 7 is `passed` only when a single challenge file completes through the CLI
without Web services, the result is readable through the V3 API projection,
limits and exit codes are tested, provider recovery is exercised, secrets remain
redacted, and package/container smoke checks pass.
