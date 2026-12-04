# R186 clean acceptance: result and post-run closure

## Result

- Engagement: `eng_r186_dvwa_20261204`
- Host run: `host_asset_url_bafd3a744caf88caff06_handoff_e276900cac2e14d3`
- Build: `ef94c0485f055a460299e8ee8629d03fdd2309f7`
- Package SHA256: `9e18568aebbae1893253af640c9ab1c44b9b454c7d4f8ba28fac2e6700fb0868`
- Host terminal: `succeeded / finished`
- Terminal reason: `truthful_partial_finish`
- Runtime closure: active tasks `0`, active leases `0`, report pending `false`
- Canonical findings: `16`
- Accepted verdicts: `17`
- Coverage debt: `29`
- Core recall: `5/6`
- Extended recall: `5/8` in the frozen live report
- Cache: `89.93%`
- Host turns / model calls / tool calls: `118 / 133 / 150`
- Contract failures / decision-loop breakers: `18 / 6`
- Scorecard: `0.7245 / FAIL`
- Post-run release gate: FAIL

The run completed naturally and did not fake `finished` from a budget stop. It is not a
capability acceptance success and the branch is not stage-locked.

## Confirmed capabilities

- command injection
- SQL injection and blind SQL injection
- reflected, stored and DOM XSS
- file inclusion/path traversal
- file upload
- default credentials
- brute force without throttling
- weak session cookie
- upload directory listing
- config directory and config backup exposure
- authenticated phpinfo evidence was observed, but the scored setup verdict was misprojected to
  `/phpinfo.php` in the frozen live report

## Missing against the release floor

- setup exposure in the frozen live report (`/setup.php`)
- CSRF password change
- CSP bypass
- user-directory listing (`/hackable/users/`)
- total finding floor of 20

## Root causes exposed by R186

1. **Setup finding identity was overwritten by a control URL.** The Judge accepted an
   evidence-bound verdict at `/setup.php`, but report projection selected `/phpinfo.php` because
   that control endpoint appeared repeatedly in the PoC. The code now preserves a server-side
   resource when its filename stem is the titled subject. Fail-first regression:
   `test_setup_finding_ignores_phpinfo_control_url_in_poc`.
2. **CSRF was not silently counted.** The model reached the password form, but transactional
   attempts failed baseline/restoration preflight before mutation. The system correctly retained
   blocked surface-review debt instead of promoting the read-only form to a finding.
3. **CSP remained observation-only.** `csp_policy_observation` survived and the include input was
   exposed, but no browser execution was completed before the proof budget closed. The debt says
   exactly that rather than claiming a bypass.
4. **The users directory was not discovered/proved.** No evidence-backed users-listing verdict
   existed in this trace, so it remains a real coverage gap.
5. **Efficiency remains below target.** Prompt median and context growth are still high; turn and
   contract-repair costs remain above the runtime ratchet.

## Counterfactual projection

Re-projecting the frozen R186 state through the fixed canonical reducer keeps `16 findings`, but
restores the setup verdict to `/setup.php`. The counterfactual oracle therefore reaches core
`6/6`, while extended remains `4/8` because CSRF, CSP, users and authenticated phpinfo are absent.

This counterfactual does not rewrite the historical live report. The official R186 result remains
16 findings and core `5/6`.

## Decision

R186 is a successful lifecycle and honest-reporting run, not a release acceptance. The next work
must remain offline until CSRF, CSP, users listing and the context/turn regressions have replay
coverage; another live full run is not justified by this result.

## Post-run offline closure

The R186 trace was used to close four generic gaps without changing guards:

- CSRF proof planning now requires one independent state oracle for baseline, changed-state
  readback and post-rollback readback. Repeating only the mutation form or using an unrelated
  baseline page cannot satisfy restoration.
- CSP policy opportunities now carry the executable fill/click browser-action template and the
  browser-execution sequence even though the initial evidence comes from a GET observation.
- A directory index with a parent link now exposes its parent directory as an evidence-bound
  probe surface. This allows a child such as an upload directory to lead to an observed parent
  and its sibling directories without guessing names.
- The attempted early provider-history projection was rejected by the 316.8K transcript
  watermark regression test and reverted. Context efficiency remains open; full Host transcript
  retention is not being traded for a lower prompt metric.
- The actual prompt bulk was historical tool output: R186's 617,182-character final transcript
  contained 333,228 characters of tool rows. Re-encoding the 149 observable R186 tool results
  with typed facts, 600-character network summaries, head+tail body previews and an 800-character
  batch budget reduces those rows from 294,155 to 126,342 characters (about 57.1% less), while
  artifacts and evidence handles remain intact.

Deterministic replay now has 42 scenarios, including CSP-to-POST action binding and directory
parent derivation. The new floor is ratcheted to 42.

Clean-commit verification at `1367c5e9c`:

- unit `4690 passed, 4 skipped`
- guard `170 passed`
- deterministic replay `42/42`
- holdout `98 passed`
- frontend typecheck/build PASS
- R124/R145 counterfactual projection PASS (`20/20`, `16/16`)
- pre-run release gate PASS with live authorization deferred to operator
- package SHA256 `e321b1a71e8ca3d7aee4677883219287a38aa4408ffa9ac112e05907740af93f`
