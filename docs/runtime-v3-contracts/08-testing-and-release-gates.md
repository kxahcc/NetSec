# Testing and Release Gates

## Required test layers

- unit contracts and schema roundtrips;
- provider/capability fault injection;
- adversarial capability projection tests for caps, counts, redaction, malformed
  input, semantic negations and exact-limit boundaries;
- event idempotency and crash recovery;
- fake-provider end-to-end vertical slice;
- golden trace replay;
- cross-domain holdouts;
- frontend ViewModel compatibility;
- package/headless smoke tests.

## Non-negotiable checks

- zero false success;
- zero unclassified runtime failure;
- zero active task/lease after terminal;
- 100% mutation cleanup verification;
- 100% evidence binding for accepted findings;
- every bounded projection propagates `truncated` and truthful source/projected
  counts; secret-redaction corpus checks are release blockers;
- malformed target/tool data produces typed failure or explicit issues, never a
  silent empty projection or provider crash;
- zero target/benchmark literals in Agent core;
- new unknown scenario requires no Agent/Judge/frontend core edits;
- cache/turn/call/cost must meet or improve the frozen ratchet;
- `RunViewModel.harness_metrics` must expose steady-state cache (>=90% when
  measured), stable-prefix, memory-scope, delegation-contract and
  recovery-replay gates; missing provider cache telemetry is `not_measured`, not
  a synthetic zero, while missing RunSummary usage remains a release-gate failure;
- repeated stochastic runs use median/worst-case, not one best run.
- token, cache and cost telemetry retains provenance through durable events,
  execution ledgers and summaries: provider-reported usage, explicitly marked
  projected usage, unavailable usage and finite cost estimates remain distinct;
  missing values cannot become synthetic zeroes, and estimated cost is never
  represented as a Provider invoice or reconciled deduction;
- steady-state cache is a hard per-Run and aggregate `>=90%` floor; missing
  Provider cache telemetry is `not_measured` and blocks `go`, while a measured
  Run below the floor is a stop;
- exact billing claims require Provider request-level usage, invoice or
  settlement reconciliation; account-balance deltas are not attribution proof.

No live full run is an integration debugger. A failure first becomes a frozen
trace, offline regression/fault test, then a new live acceptance only after all
affected gates pass.

During active development, use fixtures, replay, fake Providers and fake target
or Docker lifecycle fault injection. Do not spend live model or target budget
on unfinished iterations; reserve live execution for explicit stage acceptance
after the affected offline gates are green.

For the V3.2 program, V3.2.1–V3.2.4 are development stages and have no paid
official benchmark or real-provider acceptance gate. They proceed only through
offline contract, replay, synthetic-task, fake-Provider/platform, real local
tool, fault-injection, budget-simulation and cache/context gates. Live model or
official benchmark A/B is a single V3.2.5 release-acceptance activity, authorized
only after the combined runtime passes full offline closure, independent audit
and a high-confidence maturity review. A mid-development live run may not be
used as evidence to skip an incomplete design or to infer final competitiveness.

