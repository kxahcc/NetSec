# R187 clean acceptance: frozen result and decision

## Result

- Engagement: `eng_r187_dvwa_20261204`
- Host run: `host_asset_url_bafd3a744caf88caff06_handoff_036508131d799cb8`
- Build: `7cfc3b75944f6fa2469a7aeda771e397eb5c3dfd`
- Package SHA256: `b29962b22dbff1e52ae081edd52539cb32cdbd9a1f21fe0f9d10a2dcc6a834f6`
- Host terminal: `succeeded / finished`
- Runtime closure: active tasks `0`, active leases `0`, `report_pending=false`
- Canonical confirmed findings: `14`
- Accepted verdicts: `16`
- Coverage debt: `34` blocking, `0` deferred
- Core recall: `5/6`
- Extended recall: `2/8`
- Cache: `87.47%`
- Host turns / model calls / target tool calls: `109 / 120 / 164`
- Contract failures / decision-loop breakers: `13 / 5`
- Scorecard: `0.7449 / FAIL`
- Capability gate: FAIL against both R124 and R145
- Maturity gate: FAIL

The run reached a truthful, naturally completed Host lifecycle. It is not a capability or release
acceptance. The branch must not be stage-locked, and the result must not be rewritten by offline
repair.

## Confirmed findings

The 14 canonical findings covered command injection, SQL injection, blind SQL injection, file
inclusion, two independently bound upload proofs, stored XSS, DOM XSS, setup exposure, weak session
cookie handling, config directory listing, config template disclosure, config backup disclosure,
and a bounded brute-force authentication oracle.

All 14 findings were evidence-bound (`14/14`), there were no duplicate confirmed findings, and no
surface observation was misclassified as a vulnerability.

## Capability loss

Against R124's 20-finding floor, the scored capability gate reports these regressions:

- reflected XSS is not terminal in the canonical ledger;
- CSRF password change is missing;
- brute force was accepted under `brute_force_authentication`, but was not bound to the canonical
  `brute_force` capability class;
- upload directory listing is missing;
- total confirmed findings fell from 20 to 14;
- core recall fell from 1.0 to 0.8333;
- extended recall fell from 0.8333 to 0.25.

R145 additionally exposes missing user-directory listing and authenticated phpinfo capability.
DVWA's full surface still lacks CSP bypass, despite the CSP page and its input being observed.

The reflected-XSS evidence is a contract/projection failure, not absence of a target result. The
browser observation contains target-origin execution, and the model submitted the bounded claim at
turn 105. The obligation still became `not_attempted` with
`claim_contract_failure_repeated`. Brute force is likewise a taxonomy-binding loss: the proof was
accepted, but its class did not match the external capability identity.

## Root causes

1. **Claim-finalization cooldown still outlives the proof tail.** Claim submission was unavailable
   until turn 104; the reflected-XSS claim then failed its contract repeatedly and the next
   submission cooldown extended beyond the stop boundary. The evidence was `claim-ready`, but the
   state machine could not turn it into a terminal verdict. This is the principal reason a solved
   core XSS disappeared from the score.
2. **Accepted mechanism classes are not canonically projected.** `brute_force_authentication`
   remained a valid accepted finding but did not satisfy the `brute_force` capability identity.
   The platform preserved the finding yet lost the capability accounting.
3. **Truthful partial finish still closes with blocking debt.** At turn 109 the model chose
   `finish` while 34 blocking debts remained and target tools were frozen. `succeeded / finished`
   therefore proves lifecycle termination, not settled coverage.
4. **State-change and browser proof tails remained vulnerable to budget/cooldown ordering.** CSRF
   attempts did not reach a terminal proof, CSP never reached browser execution, and the upload/user
   directory surfaces stayed at evidence triage rather than becoming finding candidates.
5. **Efficiency remains below the historical ratchet.** Prompt median was `96,749` tokens in replay
   (`95,882` in the scorecard), cache was `87.47%`, and 109 turns / 120 Host calls were used.
   Thirteen contract failures and five loop breakers confirm that the run still spends too much of
   its budget on recovery.
6. **Cross-view metric source drift remains.** The maturity gate rejected a zero-tolerance mismatch
   between scorecard and replay prompt medians (`95,882` versus `96,749`). The two projections do
   not yet share one exact metric source.

## Gate evidence

- `docs/r187-dvwa-oracle.json`
- `docs/r187-acceptance-scorecard.json`
- `docs/r187-acceptance-scorecard.md`
- `docs/r187-host-contract-trace.json.gz`
- `docs/r187-behavior-trace.json.gz`
- `docs/r187-contract-replay.json`
- `docs/r187-final-state.json`
- `docs/r187-capability-gate.json`
- `docs/r187-oracle-regression.json`
- `docs/r187-maturity-gate.json`
- `docs/r187-release-gate.json`

Replay invariants passed, behavior-strict passed, all 42 deterministic scenarios passed, unit tests
passed (`4690 passed, 4 skipped`), guard tests passed (`170 passed`), and holdout tests passed
(`98 passed`). The wrappers were rerun on the clean evidence commit `e2730081a`, where both
`full_regression_gate` and `holdout_gate` reported PASS with `dirty=false`.

The post-run release gate is FAIL. Its independent closure ledger, runtime-ownership check, holdout
gate and full-regression gate pass. Exact-build provenance for the live package is not represented
by the evidence commit, and the capability floor and maturity gate remain blocked. No release or
stage lock is authorized.

## Decision

R187 is a clean lifecycle run and a failed capability acceptance. Do not start another live run
until the claim-finalization cooldown, canonical mechanism projection, settlement tail, and
scorecard/replay metric-source gaps each have fail-first replay coverage. The next change must
prove that the already-observed reflected-XSS and brute-force evidence projects to findings without
new target traffic.
