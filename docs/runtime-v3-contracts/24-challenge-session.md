# ChallengeSession Runtime Contract

Status: implemented in the portable Runtime V3 headless package.  
Authority: root `最终改进方案.md`, Phase 3 blueprint section P3.4 and this
document.

## Ownership

`ChallengeSessionManager` is a lifecycle and isolation layer over
`HeadlessRunner` and `AgentKernel`. It does not own vulnerability reasoning,
claim judgment, benchmark protocol interpretation or another model loop.

The model still decides how to solve a challenge. The session manager owns:

- bounded multi-session scheduling;
- session identity and durable manifests;
- per-session database, artifact and workspace roots;
- deadline observation;
- cooperative cancellation;
- terminal retention and cleanup;
- restart discovery and recovery.

## Persisted manifest

Each session writes `session.json` with:

- schema version;
- session and challenge identity;
- original challenge source path;
- lifecycle status;
- isolation root;
- retention policy;
- created/updated timestamps;
- normalized run result paths and status;
- truthful error text.

Secrets are never copied into the manifest. A recovered session reloads them
through its original challenge source.

## Lifecycle

```text
queued -> running -> succeeded | partial | failed | cancelled
                    |
                    +-> cancelling -> cancelled
```

- `queued` and `running` manifests are resubmitted after restart.
- `cancelling` is finalized as cancelled after restart rather than silently
  rerun.
- a missing challenge source becomes a failed recovered session.
- terminal sessions are not resubmitted.

## Isolation

Every session uses its own:

```text
<session-root>/
  session.json
  state/runtime-v3.sqlite3
  artifacts/
  workspace/
```

Challenge-relative paths are rewritten under this root before execution. Two
sessions can run the same challenge/run id without sharing SQLite state, browser
or shell workspaces, artifacts or reports.

## Limits and cancellation

Each challenge retains its own `max_steps` and wall-time limit. The manager
records a terminal failed lifecycle with `deadline exceeded` when a non-cancelled
run returns at or after its wall-time deadline.

Cancellation first cancels a queued future. Production session execution uses a
killable child process: a blocked model/provider/tool cannot outlive the session
wall deadline. Cancellation sends the normal cooperative signal first and kills
the child if needed. The run closes through the terminal/cancellation path and
the session manifest records the normalized result. Cancelling a terminal session
is a no-op and cannot overwrite its terminal status.

## Retention

The default terminal policy keeps:

- session manifest;
- result/report artifacts;
- SQLite database;

and removes the potentially large workspace. Policies can retain workspace or
remove artifacts/database explicitly. Retention executes on successful,
partial, failed and cancelled terminal paths.

## Concurrency and recovery

Scheduling uses a bounded thread pool. Each execution has independent Kernel,
Store, ToolRuntime state and workspace. Restart recovery scans durable manifests,
does not recover terminal sessions, and preserves cancellation intent.

Recovery source files are challenge configuration, not prior chat prose. A
session is never reconstructed from model memory or an unbound external target.
