# R187 post-run closure: claim finalization and capability identity

This document records offline fixes derived from the frozen R187 trace. It does not rewrite R187's
historical live result, does not claim a new live capability result, and does not authorize another
full run.

## Frozen evidence used

- `docs/r187-final-state.json`
- `docs/r187-dvwa-oracle.json`
- `docs/r187-contract-replay.json`
- `docs/r187-acceptance-scorecard.json`

## Closed implementation defects

1. **Repeated claim contract failures now converge to the exact safe draft.**
   After two contradictory or over-broad attempts for the same obligation, a model submission with
   the same target/method/parameter/evidence identity is normalized to the conservative,
   evidence-derived safe draft before preflight. The independent Judge still owns acceptance. This
   prevents R187's reflected-XSS state from becoming `not_attempted` solely because the model did
   not copy the already-computed safe draft.

2. **Settlement finish first materializes claim-ready safe drafts.**
   A model `finish` during frozen-tool settlement no longer immediately falls through to a partial
   close when exact claim-ready evidence remains. The platform submits at most two bounded batches
   of conservative drafts derived from existing evidence, then asks the Judge. R187's frozen state
   now projects six such drafts: reflected XSS, `/hackable`, `/docs`, `/hackable/users`,
   `/hackable/flags`, and `/hackable/uploads`.

3. **Mechanism aliases keep capability identity.**
   `brute_force_authentication` and `credential_brute_force` now canonicalize to `brute_force`.
   Re-scoring the unchanged R187 report therefore recognizes its accepted brute-force finding; the
   historical report is not modified. Extended recall in the counterfactual evaluation rises from
   `2/8` to `3/8` without inventing a finding.

4. **Scorecard and replay share one median definition.**
   Host replay now uses `statistics.median`, matching report context growth for even-length call
   sets. Replaying R187 now reports `95,882` in both projections instead of the false
   `95,882` versus `96,749` source mismatch.

5. **CSRF has a generic cross-site proof action.**
   `http_state_change_workflow` accepts `cross_site_origin`. It rejects same-origin labels, requires
   the existing target session Cookie, rejects changes containing anti-CSRF tokens, and suppresses
   automatic form-token injection for this proof mode. Only a complete change/readback/rollback
   transaction emits `cross_site_verified=true` and can materialize a CSRF evidence opportunity.
   This adds the missing agency that R187's same-site transaction could not provide; it remains a
   ProofPlan precondition, not an automatic verdict.

## Verification

- Full unit after the code changes: `4697 passed, 4 skipped`
- Guard suite: `170 passed`
- Deterministic contract replay: `46/46` scenarios pass
- Clean `release_regression_gate`: PASS (`dirty=false`, `4697` unit, `170` guard, `46/46`
  deterministic, frontend typecheck/build/checks PASS)
- Clean `holdout_gate`: PASS (`98 passed`, `dirty=false`)
- R124/R145 accepted-verdict counterfactual projection: `20/20` and `16/16`
- R187 post-fix trace replay: invariants PASS, behavior PASS, violations `0`
- R187 prompt median after the parity fix: `95,882` in both scorecard and replay

## Still open

- R187 historical live remains 14 findings and is not retroactively accepted as a 20-finding run.
- The six safe drafts must be accepted by the Judge in a future trace; their offline projection is
  not an acceptance verdict.
- CSP still lacks browser execution evidence, and authenticated phpinfo is not present in the
  frozen R187 evidence.
- Context/cache/turn efficiency remain below the runtime ratchet; the metric-source bug is fixed,
  but the historical run remains expensive.
- No new live run is authorized from these fixes alone.

The post-fix release gate confirms `closure_ledger_valid=true`,
`no_blocking_closure_entries=true`, `runtime_ownership=true`, `holdout_gate=true`, and
`full_regression_gate=true`. It remains FAIL only for historical R187 capability/metrics (and the
absence of a new run-bound release provenance): `14` findings, core `5/6`, extended `2/8`, cache
`87.47%`, 109 turns and 120 Host calls. This is the intended fail-closed result, not a new failure of
the offline fixes.
