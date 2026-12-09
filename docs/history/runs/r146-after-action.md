# R146 clean acceptance: result and root-cause closure

## Result

- Engagement: `eng_r146_dvwa_20261122`
- Build: `b71e76eead21ba96454f8db0abec3091d9b71141`
- Host run: `host_asset_url_bafd3a744caf88caff06_handoff_61fd4ec87a052d0c`
- Host terminal: `budget_exhausted`
- Findings: 12 unique confirmed, 7 classes
- Core recall: 6/6
- Extended recall: 2/8
- Evidence binding: 100%
- Duplicate confirmed findings: 0
- Endpoint coverage: 95.65%
- Input coverage: 17.95%
- Turns / calls: 102 / 117
- Prompt median: 91,342 tokens
- Cache: 88.37%
- Compactions: 0
- Coverage debt: 26
- Scorecard: 0.6633 / FAIL

The run recovered all six core capabilities but regressed from R145's 16 findings and 5/8 extended recall.
It is a failed acceptance baseline and must not be rewritten as a success.

## Confirmed root cause: selector timeout was misclassified as target unreachable

The target stayed reachable during and after the run (`/login.php` returned HTTP 200 from both Windows and
Kali). At turn 94 and again at turn 98, `browser_verify` failed with `Page.fill` / locator timeout because the
model used lowercase `txtname` while the evidence-bound form field is `txtName`. The shared diagnostic text
contained `timeout`, so the transport classifier treated both DOM-action contract errors as network outages,
entered settlement at turn 98, and prevented the remaining proof lane from running.

This is a deterministic implementation defect. Browser action failures and browser network failures are now
separate classes. `Page.fill`, `Page.click`, locator and assertion failures remain repairable proof work;
only browser navigation network errors such as `net::ERR_CONNECTION_REFUSED` or a `Page.goto` timeout count
toward `target_unreachable`.

## Confirmed root cause: case-only input aliases duplicated the same form field

The run contained both evidence-bound `txtName` / `mtxMessage` and model-only lowercase `txtname` /
`mtxmessage`. The latter inflated coverage debt and supplied the selector that caused the browser timeout.
Input inventory and applicability review now deduplicate by case-insensitive semantic identity while
retaining the evidence-bound spelling and declared type. Executable browser proof selectors use the exact
field spelling with a DOM `i` modifier.

## Confirmed root cause: sibling `expect` was ignored

At turn 94 the browser script supplied `actions` plus a sibling `expect`. The helper preserved the action
list but ignored the sibling assertion. Browser script normalization now appends a missing sibling
`expect`/`assert` to the action sequence, so a transaction cannot silently lose its proof assertion.

## Confirmed root cause: directory finding retargeted to its parent

The accepted `/hackable/uploads` verdict was projected as a `/hackable` finding. Canonical resource-subject
selection excluded the already-correct verdict target from candidate scoring, then selected the parent URL
mentioned in report prose. This created one accepted verdict without a finding and one finding without an
accepted verdict. The exact proved subject now remains a candidate and wins when its own index/disclosure
is present; form-to-resource retargeting still works.

## Remaining observations

- The first report writer completed, then a second writer ran after a later Stage1 assessment emitted a
  real `stage1.summary` content event. A later third launch was traced to
  `agent_runtime.worker_pool_configured`, a pure scheduler event. The report watermark now excludes all
  `agent_framework.*`, worker-pool and production-service-handler plumbing while retaining real
  `host.*`, `evidence.*`, `stage1.summary` and judgement facts. Final task state has all writers completed
  and no active lease/task.
- Four successful-read repeats predate the R146 run and are preserved in the behavior baseline. They do not
  breach the loop-breaker score target but show the importance of durable receipt checks.
- CSRF, brute force, CSP, stored XSS and two directory findings were not claimed before the false
  unreachable settlement. These are capability regressions caused by the run terminating early, not proof
  that the corresponding evidence engines are absent.
- Context remains above the mature target: prompt median 91,342, cache 88.37%, 102 turns and 117 calls.

## Reflexion and cache-safe reminder closure

The first repair round separated browser-action failures from transport failures, but that was still too much
platform-side guessing. The runtime now treats a failed browser action as an explicit reflection event:

- `browser_verify` reports structured `failure_stage`, failed action/selector, available form fields and
  suggested exact selectors instead of placing a diagnostic JSON blob only in prose.
- Host persists failed action shapes in a bounded repair ledger, so the error survives the recent-result
  window.
- A compact `action_reflexion_required` reminder is appended once per failed action shape. It is placed in
  the volatile append-only tail, never in the system/scope/stable prefix, and is capped by signature and
  attempt count.
- The reminder survives transcript compression through the model-visible active reflexion state, while the
  stable system/scope hashes remain unchanged.
- Repeating the same failed browser action shape with only a changed marker is blocked before execution,
  even if the bytes differ. The model must change the selector/action or explicitly use
  `intentional_refresh` after a state change.
- A successful browser repair clears the active reflexion and records a bounded resolution receipt.

This addresses the actual autonomy gap: the agent now receives an actionable diagnosis and is forced to
change strategy, rather than relying on the operator to infer intent from a generic timeout string.

Verification for this reflexion layer: full unit `4508 passed, 4 skipped`; guard `170 passed`; affected
Host/browser/context/domain/replay aggregation `623 passed`. The regression explicitly checks that the
system and scope hashes remain byte-stable before and after the reminder is inserted, while only the
volatile tail changes.

## Regression gates added

- Browser selector/action timeouts never increment target-unreachable state.
- Browser navigation network errors still trigger the bounded unreachable gate.
- Sibling browser assertions are appended to `actions`.
- Case-only form aliases collapse to the evidence-bound field and its exact spelling.
- Directory findings retain the proved child resource rather than a parent mentioned in prose.
- R146 replay is frozen with 12 findings, 26 debt, 6 duplicate-action signatures and the false-unreachable
  terminal as a historical failure baseline.
