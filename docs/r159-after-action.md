# R159 clean acceptance: result, root causes and residual gaps

## Result

- Engagement: `eng_r159_dvwa_20261122`
- Build: `40849ae5be535f2b98c9fa14ed3e12434083f168`
- Host run: `host_asset_url_bafd3a744caf88caff06_handoff_6add282608f990ef`
- Host terminal: `budget_exhausted / unresolved_work_at_settlement_end`
- Findings: 16 unique confirmed, 7 classes
- Core recall: 6/6
- Extended recall: 4/8
- Evidence binding: 100%
- Endpoint coverage: 100%
- Input coverage: 20.93%
- Prompt median: 94,509 tokens
- Cache hit: 88.96%
- Turns / Host calls / tool calls: 110 / 126 / 187
- Contract failures: 23
- Decision-loop breaker events: 2
- Duplicate successful actions: 7
- Coverage debt: 25
- Scorecard: `0.71 / FAIL`

This was the only R159 acceptance run. It is frozen as a failed baseline and
was not followed by another run. The `budget_exhausted` terminal state means the
settlement window ended with unresolved claim-ready/proof work; it is not a
claim that the provider balance was exhausted.

## Capability result

The six core capabilities were accepted: SQL injection, command injection,
reflected XSS, file inclusion, unrestricted file upload and setup exposure.

Four scored extended capabilities were also accepted: weak session, CSP
execution, user-directory listing and authenticated phpinfo. Six unscored
findings covered the config backup, blind SQLi, `/hackable`, `/hackable/flags`,
`/docs` and `/config` exposures.

The following extended capabilities were not converted into accepted findings:

- stored XSS;
- tokenless CSRF password change;
- bounded brute-force credential behavior;
- uploads-directory listing.

The capability release gate therefore failed against both historical floors:

| Baseline | Required high-watermark | R159 | Gate |
| --- | --- | --- | --- |
| R124 | 20 findings, core 6/6, extended 5/6 | 16, 6/6, 4/8 | FAIL |
| R145 | core 6/6, extended 5/8 | 6/6, 4/8 | FAIL |

R159 does not replace R124 as the finding-count high-watermark and does not
replace R145 as the lifecycle/cost baseline.

## Root causes exposed by R159

1. Stored XSS did not converge. The Agent observed title execution, but the
   `browser_verify` assertion marker did not match the durable write. Turns 98,
   101 and 102 repeated the same browser action and the claim remained in
   testing as proof debt.
2. CSRF was identified but never received the complete tokenless
   state-change/readback/rollback proof. Upload cleanup, stored XSS and
   brute-force work displaced it before tools froze.
3. Brute-force produced bounded repetition and no-throttle observations, but the
   evidence was not represented as a durable `credential_accepted` oracle bound
   to the brute endpoint, so the claim could not become ready.
4. The uploads-directory claim was rejected because the Judge-facing evidence did
   not expose the request's cookie-free/anonymous provenance clearly enough.
   Internal provenance existed but was not carried into the adjudicated view.
5. Upload mutation cleanup remained as coverage debt.
6. The uploads directory still contained `cspfnz918.js` from an earlier run.
   This was removed only after the R159 result was frozen.
7. The embedded worker retained `active_run_count=1` after all real Host runs,
   tasks, leases and Report Writer work had completed. This was a stale daemon
   projection, not active work.
8. Results Writer fell back to deterministic markdown after the model narrative
   failed validation.

These are capability and contract failures, not evidence that DVWA itself was
too difficult or unreachable.

## Replay and lifecycle audit

The frozen contract replay covers 110 turns, 113 state snapshots, 22 verdicts and
25 coverage-debt rows.

- State invariants: PASS, `violations=[]`.
- Behavior-strict replay: FAIL with seven duplicate successful actions.
- Settlement windows: 1.
- Report Writer completion: 1.
- Results narrative: deterministic fallback.
- Audit narrative: model.

The duplicate actions are concentrated in repeated `curl_http_probe` calls and
the stored-XSS `browser_verify` retries. The state machine did not corrupt
terminal records, but the decision loop did not turn repeated observations into
a new proof strategy quickly enough.

## Post-run cleanup and guard changes

- The R159 uploads residue was removed and the authenticated autoindex was
  verified empty.
- The r158 service was restarted with the same exact package to clear the stale
  daemon projection. `/health` now reports commit `40849ae5be53`, dirty=false,
  worker running, and active run/lane/ready/claimed/lease all zero.
- `scripts/check_dvwa_preflight.ps1` now fails closed unless
  `/hackable/uploads/` is an exposed autoindex with no uploaded entries.
- The failed R159 oracle, capability gate, scorecard, contract replay and both
  traces are retained as immutable acceptance evidence.

## Status

R159 is **FAIL** and the system is **NO-GO for another live run**. The next work
must repair the four missing capability conversions, eliminate repeated browser
actions and contract recovery, complete upload cleanup, reduce prompt/turn cost,
and make the results narrative pass without fallback. Any later candidate must
pass the R124/R145 capability gate before it can be considered an improvement.

Artifacts:

- `docs/r159-acceptance-scorecard.json`
- `docs/r159-acceptance-scorecard.md`
- `docs/r159-dvwa-oracle.json`
- `docs/r159-capability-gate.json`
- `docs/r159-contract-replay.json`
- `docs/r159-host-contract-trace.json.gz`
- `docs/r159-behavior-trace.json.gz`
