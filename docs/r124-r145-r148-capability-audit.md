# R124 → R145 → R148 capability and regression audit

## Executive conclusion

The current implementation has closed several deterministic causes of the
regression, but the system is **not yet live-certified** against the historical
capability high-watermarks.

- R124 remains the recall high-watermark: 20 findings, core 6/6.
- R145 improved lifecycle correctness and cost but already regressed recall to
  16 findings.
- R148 improved from the crashed R147 but regressed further to 13 findings and
  core 5/6.
- Current offline replay still reconstructs R124's 20 findings and R145's 16
  findings with zero invariant violations. That proves the historical evidence
  is preserved by the current audit path, not that a new model execution will
  rediscover the same capabilities.

## Run comparison

| Run | Findings | Core | Extended | Input cov. | Endpoint cov. | Turns/Calls/Tools | Cache | Terminal |
| --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | --- |
| R124 | 20 | 6/6 | 5/6 | 27.66% | 98.31% | 117 / 148 / 208 | 89.83% | budget_exhausted |
| R145 | 16 | 6/6 | 5/8 | 15.56% | 91.67% | 110 / 122 / 155 | 86.49% | finished partial |
| R148 | 13 | 5/6 | 2/8 | 34.21% | 91.49% | 115 / 131 / 179 | 87.56% | finished partial |

This table exposes the core objective conflict: R145 scored higher while
finding fewer vulnerabilities because it terminated more cleanly and used fewer
calls. Completion and cost were optimized ahead of guaranteed capability
preservation.

## Capability matrix

| Capability | R124 | R145 | R148 | Current judgement |
| --- | --- | --- | --- | --- |
| SQL injection | hit | hit | hit | stable |
| Command injection | hit | hit | hit | stable |
| Reflected XSS | hit | hit | hit | stable |
| File inclusion/traversal | hit | hit | hit | stable |
| File upload | hit | hit | hit | stable |
| Setup exposure | hit | hit | missing | implementation repaired; live proof pending |
| Stored XSS | hit | missing | hit | recovered in R148 |
| CSRF password change | hit | hit | missing | not closed |
| Brute-force behavior | hit | missing | missing | not closed |
| Weak session | hit | hit | hit | stable |
| Upload directory listing | hit | hit | missing | not closed |
| User directory listing | unscored | hit | missing | not closed |
| Authenticated phpinfo | unscored | hit | missing | implementation repaired; live proof pending |
| CSP execution | unscored | missing | missing | not closed in any acceptance run |
| Source-viewer traversal | missing | missing | missing | not closed in any acceptance run |
| Blind SQLi | unscored | unscored | unscored | evidence appears, candidate promotion not scored |
| DOM XSS | unscored | not scored | unscored | evidence appears, oracle promotion not closed |

## Deterministic causes repaired

1. Anonymous proof was converted into session-attached proof by automatic
   browser-cookie injection. Explicit `auth_mode=anonymous|none` is now a hard
   no-session boundary in both Host and generic worker paths.
2. Hard-cap context compaction removed evidence refs, method, parameter and
   basis from debt rows. Debt projection now preserves an actionable identity
   and bounded evidence pointers.
3. Claim-ready work could be hidden by partial completion. `safe_to_finish` now
   depends on canonical claim-ready obligations/opportunities and unresolved
   work ends as `budget_exhausted`, not false `finished`.
4. Deferred claims had no executable next step. They now expose
   `claim_contract_gap` and `repair_plan` with required/one-of evidence kinds,
   evidence shape and candidate tools.
5. Breadth/fairness checkpoints competed with ready proof. Ready claims suspend
   those checkpoints while retaining canonical breadth debt.
6. Capability loss was detected only after a full run. A release gate now
   compares candidate oracle results against R124 and R145 and exits non-zero on
   any capability/count/recall regression.
7. R124 and R145 are now golden replay floors; R148 is frozen as a failure
   baseline.

## Critical gaps still open

These prevent declaring the system mature:

- A new live run has not demonstrated that setup exposure, CSRF, brute-force,
  directory listings and authenticated phpinfo reach accepted findings again.
- CSRF in R148 was refuted because the recorded request produced explicit
  `CSRF token is incorrect` responses, while R145 had accepted a tokenless
  state change. The security-level/session baseline and proof contract must be
  reconciled before CSRF can be called restored.
- CSP execution and source-viewer traversal have never been accepted in the
  three compared runs.
- R148 still had 31 contract-recovery events, 24 workflow corrections, 18
  repeated artifact reads, nine duplicate successful actions and two
  settlement windows.
- Claim partitioning can still defer a subset of a provider claim batch. The
  new repair plan/finish gates prevent silent loss, but an efficient durable
  claim queue is still needed.
- Offline replay validates historical traces; it does not yet execute R124/R145
  model outputs through every current decision branch as a full counterfactual.
- Eight remote framework tests fail on the reused Kali environment and reproduce
  on the previous build. They are deployment-environment debt, but still leave
  the exact-package gate not fully green.

## Release rule

No new live run should be treated as an improvement unless:

1. R124/R145 replay floors remain green.
2. The candidate oracle passes the capability release gate.
3. No unfinished claim-ready work can produce `finished`.
4. The candidate findings are at least the historical high-watermarks without
   sacrificing evidence binding or duplicate quality.

Until then, the correct status is **implementation improved, capability recovery
not yet live-certified**.
