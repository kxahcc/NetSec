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
- `web.http.session.create` explicitly creates a per-task `session_id` cookie
  handle; `web.http.session.request` preserves it across HTTP steps without
exposing cookie values as evidence. Cookies are origin-scoped and are never sent
to a different scheme/host/port in the same task;
- browser `create`, `close` and `list` without a target are bound to the task's
  authorized target for policy evaluation but perform no network request;
- terminal close, cancellation and manager `finally` paths call registered
  cleanup hooks so browser processes and persistent shells cannot outlive the
  run.

Session handles are process resources, not durable proof. Pause/resume and
restart close them. A later browser operation must explicitly `create` a new
session when the old handle is absent; evaluate/fill/click against an unknown
session fails closed instead of silently creating an `about:blank` page. HTTP
cookie sessions follow the same rule and require an explicit create after
resume/restart.

Effect classification is resolved for the exact action arguments. HTTP
`GET/HEAD/OPTIONS` are read-only; write methods and unknown methods are external
side effects and require mutation cleanup. Arbitrary browser JavaScript is a
separate `web.browser.evaluate` capability with external-side-effect semantics.
Each browser capability enforces its own operation allow-list at the handler
boundary, so passing `evaluate` through the inspect schema cannot bypass effect
classification. Existing-session operations without a URL bind to the task's
authorized target. Browser fill/wait are local read-only interactions; click and
press remain external side effects with cleanup obligations.

Process execution is conservative by default. A reviewed basename allow-list for
known read-only scanning/analysis binaries resolves as read-only; interpreters,
shells, unknown binaries and write-capable tools remain external side effects.
Argument-level deny tokens keep options such as `nmap --script` external even
when the basename itself is normally read-only.

Mutations can be closed only through `mutation.verify_cleanup` with baseline,
mutating, compensating-action and post-cleanup readback observations in strict
order, bound to the same target. A cleanup action names `cleanup_for`; it does
not create a second independent mutation debt.

## Error and retry semantics

Timeout, transport, policy, scope and process-crash errors remain structured
observations. Provider fallback is allowed only when the error explicitly marks
it safe and the capability provider chain permits it.

## Exit gate

Phase 2 is `passed` only when generic adapters, scope/approval gates, artifact
and evidence capture, mutation lifecycle, batch isolation and the clean-commit
release regression all pass without target-specific literals.
