# Phase 7: Headless CLI and Packaged Agent

Authority: `docs/design/runtime-v3-authoritative-design.md`, Phase 7.

## Command

```
netsec init [--home PATH]
netsec doctor [--home PATH] [--probe] [--environment PROFILE] [--strict]
netsec env list|show|check|remove ...
netsec env add local|ssh|docker|mcp ...
netsec env mcp list|add|remove|probe ...
netsec serve [--home PATH] [--check]
netsec worker [--home PATH] [--once]
netsec run --task challenge.yaml
netsec status --task challenge.yaml
netsec pause --task challenge.yaml
netsec resume --task challenge.yaml [--max-steps N]
netsec cancel --task challenge.yaml
```

The command has no Web or PostgreSQL dependency. It writes one SQLite V3
EventStore and one artifact volume, then emits a structured JSON result.
`serve`, `worker` and MCP connector operations import the control-plane
distribution lazily; missing optional packages return an actionable install
message instead of breaking the portable headless command.

## Durable home and onboarding

`init` creates a versioned runtime home with config, secrets, state, logs,
artifacts, workspaces, packages, materials and knowledge-inbox directories. It
never overwrites existing durable files. A repository checkout preserves the
existing `artifacts/runtime-v3` and `knowledge/inbox` locations; a custom home is
self-contained.

`doctor` projects Python, core dependencies, home layout, secret permissions,
environment profiles, optional control plane/Web build, SSH, Docker and an
optional selected environment readiness check. Required failures are blocking;
optional product layers produce warnings with exact repair commands. `--strict`
turns any degraded state into a nonzero exit code.

Execution environment profiles are persisted by `netsec_execution_service`,
not the product API. The CLI can add local, SSH, Docker and Remote MCP
profiles, read them back and run the same readiness projection used by the Web
control plane. MCP connector metadata and read-only `initialize` / `tools/list`
probes share one operation implementation between CLI and HTTP routes.

Portable imports are an explicit boundary: importing
`agent.runtime` must not load the optional V2
LangChain/LangGraph stack. Historical top-level framework exports are resolved
lazily so existing V2 imports remain compatible without contaminating the
container runtime.

## Challenge contract

A challenge file declares:

- TaskAdapterSpec;
- provider/plugin selection;
- optional secret environment file;
- optional `scope_targets` network authorization values (when omitted, a fixed
  `task.target` remains the fallback scope);
- optional `tool_env_allowlist` naming task-level environment variables that
  local process executables may inherit; provider API-key variables are excluded
  from this path;
- optional declarative `external_target_lifecycle` for a platform-managed
  external target: separate control/target scopes, status/start/stop request
  mappings, start/stop idempotency declarations, bounded retry/readiness and an
  optional reset policy;
- optional `TaskSpec.metadata.context_selection_policy` with
  `mode: proof_graph` for bounded graph-derived working memory; legacy remains
  the default and invalid policy fields fail back to legacy;
- optional MCP/tool injection;
- run ID and filesystem locations;
- step and wall-clock limits.

Secrets are injected into the provider bundle and never copied into TaskSpec,
prompt context, structured results or reports. Local process runners inherit
only explicitly allowlisted task environment names; other credential-like names
remain filtered by the process-environment boundary.

External target control and evaluator credentials are resolved only inside
their platform request boundaries. They are not added to the model tool
environment by that lifecycle. The platform writes only the current generation,
state and authorized ready endpoints to the task workspace
`target-state.json`; a configured reset policy may expose the root-only
argument-free `target.lifecycle.reset` capability whose execution and cleanup
proof remain platform-owned.

`status` is read-only and projects the same SQLite event store. `pause` and
`cancel` write bounded run-scoped control requests consumed by the Kernel at
step boundaries; `resume` records the durable `run.resumed` transition and
rehydrates observations, evidence, artifact pointers and tool state from the
same store. Control markers live under the event-store directory and are
removed when the run reaches a non-paused terminal state.

`run --resume`, `resume` and single-task `competition --resume` accept finite
budget overrides (`--max-cost-usd`, `--max-uncached-tokens`, optional
`--max-total-tokens`, `--max-tool-calls`, and the applicable step override).
Extensions only raise the frozen ceiling of the same Run; they never reset
usage, evidence, workspace or target history. The resumed context receives an
operator continuation notice describing the extension and instructs the model
to continue from current state instead of repeating a previous `finish` unless
the objective and report obligations are actually complete. Optional
`max_total_tokens` counts cumulative prompt tokens including cache hits; long
benchmark sessions should normally budget with `max_cost_usd` and
`max_uncached_tokens` instead.

## Product publication

A headless challenge may declare `publication.enabled: true` or receive
`--publish-home PATH` / `--no-publish` on `run`, `resume`, `status`, `pause`,
`cancel` and `competition`. Publication writes the Run events, evidence and
content-addressed artifacts into the selected RuntimeHome, registers the
project and a WorkSession, and links the Run to them in the same product
database used by the Web console. `--project-id`, `--project-title` and
`--work-session-title` override registration labels; omitted project IDs use a
stable adapter-derived headless project. Resuming the same Run reuses its
project and WorkSession rather than creating duplicates.

Published Runs carry `execution_owner=headless_cli` in their frozen TaskSpec.
The control-plane recovery supervisor skips those Runs so merely opening the
Web service cannot start a second executor behind the headless process. The
same stored metadata allows Web read models and project-task views to project
the external Run without benchmark-specific branches.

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
