# R181 capability-gap remediation

## Scope

R181 is a successful checkpoint closeout, not a clean same-build acceptance run. It retained 17 unique
findings, core recall 6/6, evidence binding 100%, cache 89.68%, and a natural `finished` terminal state.
The capability delta against the R124 high-watermark was traced to concrete control-flow defects rather
than a free-form claim that the model behaved differently.

## Defects and fixes

1. **Deadline ownership violation.** The critical proof deadline discarded a valid model-selected safe
   GET for a directory linked by the target. Deadline priority is now advisory. Settlement still blocks
   release completion when proof debt remains, but the platform no longer prevents the evidence-producing
   action.
2. **Authentication retry disappeared.** A followed `302 -> login.php -> 200` chain was treated as a
   successful content visit because only the final status was considered. The parser now retains the
   response chain and Host does not mark a protected endpoint visited when any redirect target is
   authentication UI.
3. **Blind-SQLi differential was lost.** Exact differential pairing requires identical parameter sets.
   A path baseline and one altered parameter set now produce a durable `http_perturbation_delta` that is
   explicitly not claim-ready and asks for a same-parameter control/payload pair.
4. **Weak-ID operation surface was absent.** Submit controls were discarded as generic buttons. Forms
   with data fields still treat submit controls as controls, while hidden-token-only/action-only forms
   now produce an `operation` input unit. Observed HTML forms are extracted from the complete response
   but only compact fields and evidence pointers enter Host state.
5. **Repeated CSP failure never changed strategy.** Argument-level repair could keep changing a marker
   while the proof delivery strategy was already disproved. Two failures for the same tool/target now
   append one cache-safe strategy-reconsideration reminder and require a different observed evidence path
   or an explicit blocked disposition.
6. **Weak-session sequence had no proof shape.** `session_sequence_delta` is now a target-bound weak-session
   evidence kind, and the proof plan requires a bounded same-session generation action plus a predictable
   relation before claim submission.

## Validation

Implementation commit: `fbca2ebb3`.

- Focused Host/proof/parser regression: 519 passed.
- Surface discovery/input/release subset: 558 passed.
- Guard suite: 170 passed.
- Final full unit run: 4672 passed, 4 skipped. The only warnings are pre-existing Pytest collection
  warnings for request/store model classes named with a `Test` prefix.
- Deterministic replay: 38/38 passed, including authentication-retry frontier, incomplete HTTP delta,
  dynamic operation-surface and repeated-failure strategy scenarios. Closure ledger: 75 entries,
  63 `closed_by_replay`, 12
  `empirical_pending`, 0 open design or implementation blockers.

## Remaining empirical debt

These fixes establish that the failed observations can remain visible and lead to the correct next class
of evidence. They do not manufacture target interaction. Weak-ID, CSP execution, blind-SQLi proof and the
authenticated phpinfo retry still require a new authorized clean run before the R124 capability floor can
be certified.
