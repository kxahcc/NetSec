# Phase 2: Tool Runtime V3

Authority: root `最终改进方案.md`, Phase 2 and Chapter 12.

## Scope

Phase 2 provides generic execution infrastructure. Domain-specific tool packs
belong to Phase 3.

Required components:

- capability descriptor consumer;
- local binary process adapter;
- persistent shell session;
- HTTP adapter;
- browser adapter over a provider-neutral driver;
- MCP bridge;
- content-addressed artifact store and automatic evidence binding;
- scope and policy enforcement;
- action approval;
- effect classification and mutation lifecycle;
- isolated batch execution.

## Execution rules

- the model submits only `tool_id` and semantic arguments;
- platform resolves provider, scope, policy, approval and timeout;
- tools return observations only;
- `read_only`, `mutating` and `external_side_effect` come from the capability
  descriptor and cannot be downgraded by tool output;
- mutating observations carry mutation identity and cleanup state;
- mutation identity is scoped to run/step/action hash, so repeating the same
  action in a later step is a new mutation occurrence and cannot collide with a
  prior durable event key;
- a mutation cannot be called clean without baseline, rollback and same-path
  readback observations;
- oversized output is stored as an artifact and represented by a bounded
  summary/pointer;
- target output is untrusted data regardless of HTTP status, browser text or
  MCP response;
- one failed batch item cannot suppress observations for later valid items.

## Persistent resources

Browser and shell state are run resources, not one-shot adapter calls.

- `PlaywrightBrowserDriver` serializes every Playwright operation on one worker
  thread and keeps one browser context/page per `session_id`;
- browser `create`, `navigate`, `inspect`, `evaluate`, `fill`, `click`, `press`,
  `wait`, `screenshot`, `close` and `list` operate on that persistent session;
- `exec.session.create`, `exec.session.run`, `exec.session.list` and
  `exec.session.close` preserve shell environment and working directory across
  kernel steps;
- browser `create`, `close` and `list` without a target are bound to the task's
  authorized target for policy evaluation but perform no network request;
- terminal close, cancellation and manager `finally` paths call registered
  cleanup hooks so browser processes and persistent shells cannot outlive the
  run.

## Persistent resources

Browser and shell state are run resources, not one-shot adapter calls.

- `PlaywrightBrowserDriver` serializes every Playwright operation on one worker
  thread and keeps one browser context/page per `session_id`;
- browser `create`, `navigate`, `inspect`, `evaluate`, `fill`, `click`, `press`,
  `wait`, `screenshot`, `close` and `list` operate on that persistent session;
- `exec.session.create`, `exec.session.run`, `exec.session.list` and
  `exec.session.close` preserve shell environment and working directory across
  kernel steps;
- browser `create`, `close` and `list` without a target are bound to the task's
  authorized target for policy evaluation but perform no network request;
- terminal close, cancellation and manager `finally` paths call registered
  cleanup hooks so browser processes and persistent shells cannot outlive the
  run.

## Error and retry semantics

Timeout, transport, policy, scope and process-crash errors remain structured
observations. Provider fallback is allowed only when the error explicitly marks
it safe and the capability provider chain permits it.

## Exit gate

Phase 2 is `passed` only when generic adapters, scope/approval gates, artifact
and evidence capture, mutation lifecycle, batch isolation and the clean-commit
release regression all pass without target-specific literals.
