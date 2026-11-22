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

## Post-run implementation closure (offline)

The following fixes were implemented after R159 was frozen. They are not a
replacement result and do not convert R159 into a successful run:

- `resource_read` now has a two-open limit per artifact URI. R159 performed 54
  reads over 24 URIs with 30 repeated opens; this rule caps the same trace at
  at most 34 actual reads and 10 repeated opens. A third read is allowed only
  with `fresh_observation=true` after a successful target mutation.
- Browser actions use a serialization-stable action identity, so the repeated
  identical `browser_verify` calls from turns 99-101 are stopped before
  execution even when the provider serializes `script` differently.
- Stored-XSS proof frontier contracts now use
  `http_state_change_workflow`: change, post-change readback, browser
  `effect_probe`, rollback and same-path restoration readback. Browser
  fill/click alone is no longer presented as a state-change proof.
- Transaction workflows emit a typed `state_change_readback` fact with the
  readback method and target, so stored-XSS claims can bind the POST write to
  the GET/browser execution instead of remaining `testing`.
- CSRF and upload frontier contracts now expose complete transaction templates
  with baseline, change, readback, rollback and restoration evidence.
- `http_intruder.payloads` is generated as a real array schema, and the new
  `known_valid_payload` field creates `credential_accepted` only when the
  already-known valid control actually matches.
- Sensitive-surface evidence now preserves per-request auth provenance. An
  anonymous uploads-directory readback remains anonymous in the Judge-facing
  opportunity instead of being widened by an unrelated aggregate request.
- Mandatory state-change/client-execution proof checkpoints suppress generic
  breadth and evidence-triage guidance until the observed proof lane is
  addressed or explicitly dispositioned.

Offline verification for this closure is `4542 passed, 4 skipped` in the full
unit suite before the frozen-trace closure test was added; that R159
counterfactual test separately passes, guard is `170 passed`, Ruff is clean, and
`git diff --check` is clean. No new live run was started. The R124/R145
capability high-watermark remains the release floor; a future run must still
prove the four missing conversions and upload cleanup on the live target.

The closure commit is `9325fd6be52c34f3ea7d3d25d3a0cdf19987084b`. Exact package
`netsec-agent-v2-phase-r-v2-9325fd6be.zip` has SHA256
`ba63128b1a68ac26976a926a49a09bba51e2c209d1a4dee51faf21769421ebe2`. Kali r160
passed strict package verification and the same-package affected suite
`615 passed`. The service reports commit `9325fd6be52c`, dirty=false, worker
running, active run/lane/ready/claimed/lease all zero, fixed
`deepseek_official / deepseek-flash`, 1M/900K profile and live provider
probe=`ok`; tooling required/recommended missing counts are both zero.
