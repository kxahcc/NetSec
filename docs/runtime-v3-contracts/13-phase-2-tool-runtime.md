# Phase 2: Tool Runtime V3

Authority: `docs/design/runtime-v3-authoritative-design.md`, Phase 2 and Chapter 12.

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
- an exact tool-action signature with a definitive result is cached at the
  Kernel boundary: a repeated call is rejected from execution and receives a
  bounded `cache_reused` observation. Read-only cache keys are scoped to a state
  epoch and invalidated after side effects; side-effect keys persist until
  verified cleanup. Retryable failures and pending approvals are not frozen
  cache entries;
- mutation identity remains scoped to run/step/action hash for the first actual
  execution, so it cannot collide with a prior durable event key;
- a mutation cannot be called clean without baseline, compensating rollback,
  same-path post-rollback readback and a matching platform restoration
  fingerprint; HTTP 200, socket close or RPC OK alone never establishes
  restoration;
- oversized output is stored as an artifact and represented by a bounded
  summary/pointer;
- target output is untrusted data regardless of HTTP status, browser text or
  MCP response;
- one failed batch item cannot suppress observations for later valid items.

## Persistent resources

Browser and shell state are run resources, not one-shot adapter calls.

- `PlaywrightBrowserDriver` serializes every Playwright operation on one worker
  thread and keeps one browser context/page per `session_id`;
- a scoped browser context installs both HTTP request and WebSocket route guards;
  out-of-scope sockets are closed and a runtime without WebSocket interception
  fails closed rather than opening an unguarded browser;
- browser `create`, `navigate`, `inspect`, `evaluate`, `fill`, `click`, `press`,
  `wait`, `screenshot`, `close` and `list` operate on that persistent session;
- task-scoped `shell.exec` reuses one internal persistent shell resource so
  working directory and environment survive across Kernel steps; session
  creation and closure are platform-owned and no session id is exposed to the
  model;
- task-scoped `web.http.request` preserves an internal origin-scoped cookie jar
  across HTTP steps without exposing cookie values as evidence. Cookies are
  never sent to a different scheme/host/port in the same task;
- task-scoped `web.session.login` discovers visible form username/password/submit
  elements generically, submits them through the persistent browser context and
  returns post-login page evidence without echoing credentials. It is an
  external-side-effect tool with `requires_cleanup=false`: the browser session is
  a platform-owned task resource closed by runtime cleanup, not a target mutation
  that forces the model to log out and lose its authenticated session. Successful
  login cookies are bridged internally to the task's HTTP cookie jar so browser
  and HTTP capabilities observe the same authenticated session; cookie values
  never enter observations, summaries or model context;
- browser `create`, `close` and `list` without a target are bound to the task's
  authorized target for policy evaluation but perform no network request;
- terminal close, cancellation and manager `finally` paths call registered
  cleanup hooks so browser processes and persistent shells cannot outlive the
  run.

Session handles are process resources, not durable proof. Pause/resume and
restart close them. A later browser operation must explicitly `create` a new
session when the process resource is absent; evaluate/fill/click against an
unknown session fails closed instead of silently creating an `about:blank`
page. HTTP cookie and shell sessions are recreated lazily inside the task-owned
runtime, but their handles never enter the model contract. Browser close/list
results and missing-session errors project only semantic state or counts, never
internal session identifiers in summaries or payloads.

Effect classification is resolved for the exact action arguments. HTTP
`GET/HEAD/OPTIONS` are read-only; write methods and unknown methods are external
side effects and require mutation cleanup. Arbitrary browser JavaScript is a
separate `web.browser.evaluate` capability with external-side-effect semantics.
Each browser capability enforces its own operation allow-list at the handler
boundary, so passing `evaluate` through the inspect schema cannot bypass effect
classification. Existing-session operations without a URL bind to the task's
authorized target. Browser fill/wait are local read-only interactions; click and
press remain external side effects with cleanup obligations. `web.session.login`
is the generic form-login exception: it mutates only the platform-owned browser
session resource, carries no compensating target cleanup debt, and relies on
terminal browser cleanup rather than model-authored logout.

Process execution is conservative by default. A reviewed basename allow-list for
known read-only scanning/analysis binaries resolves as read-only; interpreters,
shells, unknown binaries and write-capable tools remain external side effects.
Argument-level deny tokens keep options such as `nmap --script` external even
when the basename itself is normally read-only.

The model never sends mutation ids, baseline ids, cleanup ids or cleanup fields.
The platform binds the lifecycle from the same-target observation stream:

- the latest successful read-only observation on the target that exposes
  comparable restoration state is the baseline. The platform derives a
  canonical restoration fingerprint from explicit `restoration_state` /
  `restoration_probe` payloads or stable state-bearing fields such as content,
  existence, frames or state values. A side effect without such a baseline is
  blocked with natural-language guidance to inspect first;
- while one mutation is pending on a target, the next side-effecting action on
  that target is recorded as its compensating action, not as a second debt;
- after compensation, a fresh read-only observation on the same target is the
  post-cleanup readback. It closes the mutation only when its restoration
  fingerprint matches the baseline fingerprint;
- a mismatching readback is recorded as `cleanup_unverified`, leaves the
  mutation pending and re-opens the compensating-action gate so the model can
  retry restoration; the failed attempt stays in the observation audit chain;
- a second side effect is rejected until that readback exists; after cleanup,
  repeating the same action receives a new step-scoped mutation id;
- every unresolved mutation blocks a successful finish, independent of the
  task's nominal outcome kind;
- an official `submit_solution` action is blocked while that target has a
  pending mutation, and the terminal reducer independently refuses to report
  `succeeded` if any pending mutation remains on an evaluator-accepted path.

The model sees only natural-language incomplete-work guidance. Internal
mutation, baseline, rollback and readback identities remain platform-owned.

## Timeout and output limits

`CapabilityDescriptor.timeout_seconds` is an upper bound enforced by the
platform. A model-supplied timeout may shorten but never extend that deadline;
process, HTTP, persistent-shell, browser and MCP adapters read the remaining
platform deadline. Process stdout/stderr, persistent session queues and HTTP
response bodies are captured incrementally with hard bounds rather than read
without limit and truncated afterwards.

## Error and retry semantics

Timeout, transport, policy, scope and process-crash errors remain structured
observations. Provider fallback is allowed only when the error explicitly marks
it safe and the capability provider chain permits it; observation-level errors
default to no fallback. Malformed provider observations are normalized to a
structured tool-crash observation.

## Exit gate

Phase 2 is `passed` only when generic adapters, scope/approval gates, artifact
and evidence capture, mutation lifecycle, batch isolation and the clean-commit
release regression all pass without target-specific literals.
