# R145 clean acceptance: result and post-run closure

## Result

- Engagement: `eng_r145_dvwa_20261121`
- Build: `cb4be6cf8e0c2a92db19e3e5bea5f09cf68efcbd`
- Host terminal: `succeeded / finished`
- Findings: 16 unique confirmed, 8 classes
- Core recall: 6/6
- Extended recall: 5/8
- Evidence binding: 100%
- Duplicate confirmed findings: 0
- Endpoint coverage: 91.67%
- Input value coverage: 15.56%
- Turns / calls: 110 / 122
- Prompt median: 74,957 tokens
- Cache: 86.49%
- Contract replay failures: 34
- Coverage debt: 17
- Report: truthful partial, blocked by the 17 debt rows
- Overall scorecard: FAIL, score 0.78

The result recovered from R143's 8 findings to 16 and from 7 to 8 classes. It remained below the
R124 count floor of 20 and below the R124/R141 extended recall floor of 83.33%.

## Confirmed coverage

- SQL injection and blind SQL injection
- Command injection
- File inclusion / path traversal
- Reflected XSS
- CSRF password change
- Weak session cookie
- File upload
- Setup exposure
- Upload, users, flags and `hackable` directory exposure
- Authenticated phpinfo exposure
- Config `.dist` and `.bak` source disclosures

## Missing oracle capability

- Stored XSS
- Brute-force / missing throttle
- CSP POST execution

These were not rejected false positives. They did not reach a claimed terminal proof.

## Root causes and fixes

1. **Stored-XSS browser action was double encoded.** Host emitted a valid JSON action sequence in
   the provider string field. `_normalize_browser_verify_arguments` wrapped the whole JSON string
   as one `expect` expression, producing `SyntaxError: Unexpected token ':'`. Three stored-XSS
   attempts therefore never submitted the form. The normalizer now parses JSON object/array script
   values into native browser actions.
2. **Cleanup proof arrived after the mutation record and was never reconciled.** The initial
   upload workflow failed rollback, but a later governed workflow and same-path HTTP 404 proved the
   artifact gone. Reconciliation previously ran only at Host initialization. It now runs after every
   typed-fact tool batch. A verified mutation also supersedes an older blocked surface review whose
   basis is that mutation.
3. **The no-progress breaker missed non-consecutive successful repeats.** Seven identical successful
   actions recurred after intervening turns. The breaker now treats an exact successful action as
   stale unless an intentional refresh is requested or a successful login/state transaction happened
   after the earlier read. Legitimate post-login rereads remain allowed.

## Remaining capability gaps

- Brute force reached only a two-response differential and remained evidence triage; it needs the
  bounded repeated credential lane with a semantic success/failure side and lockout/throttle check.
- CSP was observed with GET requests but the POST form was never submitted through Chromium. The
  known POST action contract did not become an executable late-run action.
- DOM XSS and JavaScript had real Chromium execution in the pre-run mechanism check, but the Host
  did not convert every applicable surface into a model-owned claim during this run.
- Six unreviewed input units and eleven risk-relevant unresolved inputs remained. The report is
  therefore truthfully partial rather than claiming complete coverage.
- Knowledge retrieval was used but did not shape a submitted claim (`E03=0`).
- Context improved materially versus R143 (`116,630 -> 74,957` prompt-token median and cache
  `91.15% -> 86.49%` with different token mix), but still misses the efficiency target. No
  transcript compaction occurred and the 316.8K watermark was not reduced.

## Verification of post-run fixes

- Full unit: `4485 passed, 4 skipped`
- Guard: `170 passed`
- Affected Host/ledger/context/replay/tool-depth: `549 passed`
- Ruff: passed
- Historical R145 trace is frozen as a failure baseline; no second live run was started.

## Artifacts

- `docs/r145-acceptance-scorecard.json`
- `docs/r145-dvwa-oracle.json`
- `docs/r145-host-contract-trace.json.gz`
- `docs/r145-behavior-trace.json.gz`
- `docs/r145-contract-replay.json`
- `docs/r145-oracle-regression-vs-r124.json`
- `docs/r145-oracle-regression-vs-r141.json`
