# R160 clean acceptance: result and root-cause audit

## Result

- Engagement: `eng_r160_dvwa_20261122`
- Build: `9325fd6be52c34f3ea7d3d25d3a0cdf19987084b`
- Host run: `host_asset_url_798054e338c75cb22395_handoff_1a3130dc1a01d1f3`
- Host terminal: `budget_exhausted / unresolved_work_at_settlement_end`
- Findings: 12 unique confirmed, 7 classes
- Core recall: 4/6
- Extended recall: 2/8
- Evidence binding: 100%
- Endpoint coverage: 79.07%
- Input coverage: 17.07%
- Cache hit: 89.02%
- Prompt median: 97,006 tokens
- Host turns / model calls / tool calls: 109 / 122 / 173
- Contract failures: 17
- Invalid tool arguments: 12
- Duplicate successful actions: 4
- Coverage debt: 15
- Scorecard: `0.6633 / FAIL`

This was the sole R160 clean acceptance run. It was not followed by a second
engagement or a replacement run. The result is frozen as a failed baseline.

## Capability result

Accepted scored capabilities:

- command injection;
- reflected XSS;
- file inclusion/path traversal;
- setup exposure;
- weak session;
- uploads-directory listing.

Missing scored capabilities:

- SQL injection;
- file upload;
- stored XSS;
- CSRF password change;
- brute-force;
- CSP execution;
- user-directory listing;
- authenticated phpinfo.

The capability release gate fails against both R124 and R145, including the two
new core regressions (SQLi and upload) and the historical extended gaps.

## Root causes

1. SQLi was observed but overclaimed. The trace contains a UNION response and
   SQL error/differential evidence, but the Judge correctly rejected the claim
   that the users table had been read because the cited UNION artifact was a
   marker-only request, not the claimed users-table readback. The system did not
   automatically produce a conservative SQLi candidate from the available
   error/differential evidence.
2. Upload proof failed at the workflow change stage with
   `change_verified=false`. The workflow attempted rollback, but no accepted
   write or independent upload readback existed; a mutation debt remained.
   The next attempt omitted the required rollback argument.
3. CSRF was not executed as a transaction. The first workflow was rejected
   because its baseline included credential write fields instead of a read-only
   state oracle. The target tools then froze with the CSRF surface still open.
4. Stored XSS, CSP and JavaScript surfaces were observed but remained blocked
   surface-review debt. The Agent did not complete the state-change/browser
   effect proof before settlement.
5. Brute-force evidence was accepted only against `/login.php`, not the scored
   `/vulnerabilities/brute/` endpoint. The intruder runs had no positive
   credential control (`0 matched` or `all_payloads_matched`) and the scored
   brute endpoint remained open.
6. User-directory and authenticated-phpinfo surfaces were not visited before
   the proof window closed. Endpoint coverage fell to 79.07%, with one
   discovered endpoint still unvisited.
7. The run ended with 15 blocking coverage debts. The model finished partial
   after tools froze, so the terminal guard correctly produced
   `budget_exhausted` rather than a false successful finish.
8. Context and execution efficiency remain below target: prompt median
   97,006, 109 turns, 122 model calls, 17 contract failures and 12 invalid
   tool arguments. There were no transcript compactions, so this is a working
   set and decision-shape problem, not a compaction-thrashing problem.

## Replay and lifecycle audit

The frozen replay covers 109 turns and 109 state snapshots, with 15 verdicts and
15 coverage-debt rows.

- State invariants: PASS, `violations=[]`.
- Behavior-strict replay: FAIL with four duplicate successful actions and one
  `all_payloads_matched` intruder ambiguity.
- Settlement windows: 1.
- Report Writer completion: 1.
- Report lifecycle: partial, with `host_settlement_complete=false`.

The duplicate action breaker count is zero even though the behavior replay sees
four duplicate successful actions. This is a remaining implementation gap: the
semantic identity fix is not yet covering all duplicate curl argument shapes.

## Post-run cleanup

- The uploads autoindex was verified empty after the run; `zt99.txt` returns
  404 and no uploaded entry remains.
- The r160 service still exposed a stale embedded-worker
  `active_run_count=1` after the run; it was restarted with the same exact
  package. `/health` now reports worker running with active
  run/lane/ready/claimed/lease all zero.

## Status

R160 is **FAIL** and the system is **NO-GO for another live run**. The next
change must address the upload change-stage proof, CSRF baseline contract,
SQLi conservative claim promotion, scored brute endpoint conversion, and the
remaining duplicate-action breaker gap. R124/R145 remain the capability floors.

Artifacts:

- `docs/r160-acceptance-scorecard.json`
- `docs/r160-acceptance-scorecard.md`
- `docs/r160-dvwa-oracle.json`
- `docs/r160-capability-gate.json`
- `docs/r160-contract-replay.json`
- `docs/r160-maturity-gate.json`
- `docs/r160-host-contract-trace.json.gz`
- `docs/r160-behavior-trace.json.gz`
