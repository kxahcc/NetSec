# ChallengeSession Runtime Contract

Status: implemented in the portable Runtime V3 headless package.  
Authority: `docs/design/runtime-v3-authoritative-design.md`, Phase 3 blueprint section P3.4 and this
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
- persisted absolute wall deadline (`wall_deadline_at`);
- the last pause time and whether a campaign slice pause should compensate
  paused wall time on resume;
- normalized run result paths and status;
- truthful error text.

Secrets are never copied into the manifest. A recovered session reloads them
through its original challenge source.

## Lifecycle

```text
queued -> running -> paused -> queued -> running -> succeeded | partial | failed | cancelled
                    +-> succeeded | partial | failed | cancelled
                    |
                    +-> cancelling -> cancelled
```

- `queued` and `running` manifests are resubmitted after restart.
- `paused` is a non-terminal resumable state (for example official evaluator
  pending). It is not collapsed into terminal `partial`; restart leaves it
  paused until an explicit resume or cancellation.
- resume starts a bounded queued attempt against the same session/Run state and
  passes `resume=true` through the headless boundary. The Run reattaches to its
  own events/checkpoint instead of creating a fresh run.
- resume never overwrites files already present in the isolated workspace.
- paused sessions retain their database, artifacts, workspace and hydrated
  challenge source until resume or cancellation.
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

Each challenge retains its own `max_steps`, wall-time and finite budget limits
(`max_cost_usd`, `max_uncached_tokens`, `max_total_tokens`, `max_tool_calls`).
Those limits are frozen into the headless Run's execution-budget manifest and
enforced through the shared ledger across root, delegated, Judge and Verifier
model calls. The manager
writes an absolute UTC `wall_deadline_at` when a session is created and preserves
it through pauses and process restarts. Resume receives only the remaining
time; an already-expired session becomes failed with `deadline_exceeded` before
another model call is started. A non-cancelled run that returns after the
persisted deadline is normalized to failed with exit code 20 and the same
truthful reason rather than preserving a stale paused or partial exit code.

A campaign scheduler may explicitly request a compensated slice pause, or mark
a paused task for compensation before requeueing it. For that mode, elapsed time
while the session is paused is added back to
`wall_deadline_at` when the same session resumes, so the per-task wall limit
measures active execution rather than queue wait. Pauses outside an explicit
compensation request keep the absolute deadline semantics. The campaign's own
wall deadline is never extended by this compensation.

Cancellation first cancels a queued future. Production session execution uses a
killable child process: a blocked model/provider/tool cannot outlive the session
wall deadline. Cancellation sends the normal cooperative signal first and kills
the child if needed. The run closes through the terminal/cancellation path and
the session manifest records the normalized result. Cancelling a terminal session
is a no-op and cannot overwrite its terminal status.

Session budgets are isolated. A task that reaches its own budget, wall deadline
or cancellation boundary returns its truthful terminal or paused record and
does not transfer an unbounded obligation to another ChallengeSession.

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
event Store, memory Store, ToolRuntime state and workspace. Restart recovery
scans durable manifests, does not rerun terminal sessions or auto-resume paused
sessions, preserves cancellation intent, and reattaches queued/running sessions
to an existing durable Run when one is present.

Recovery source files are challenge configuration, not prior chat prose. A
session is never reconstructed from model memory or an unbound external target.
