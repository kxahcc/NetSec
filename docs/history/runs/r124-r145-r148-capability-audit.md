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
- R159 recovered core to 6/6 and produced 16 findings, but still failed both the
  R124 and R145 capability gates: stored XSS, CSRF, brute-force and
  uploads-directory listing were missing.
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
| R159 | 16 | 6/6 | 4/8 | 20.93% | 100% | 110 / 126 / 187 | 88.96% | budget_exhausted |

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
| Setup exposure | hit | hit | missing | contract repaired; narrow mechanism re-verified |
| Stored XSS | hit | missing | hit | recovered in R148 |
| CSRF password change | hit | hit | missing | environment root identified; narrow mechanism re-verified |
| Brute-force behavior | hit | missing | missing | bounded validity/throttle oracle re-verified |
| Weak session | hit | hit | hit | stable |
| Upload directory listing | hit | hit | missing | mechanism re-verified; live claim conversion pending |
| User directory listing | unscored | hit | missing | mechanism re-verified; live claim conversion pending |
| Authenticated phpinfo | unscored | hit | missing | contract repaired; narrow mechanism re-verified |
| CSP execution | unscored | missing | missing | real Chromium mechanism re-verified |
| Source-viewer traversal | missing | missing | missing | legacy item; not in current scored extended list |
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
8. Claims split out of a provider batch are no longer ephemeral. They are kept
   in `deferred_claim_drafts`, projected back into the next workboard, and
   removed only when the same identity reaches the Judge.
9. The DVWA preflight now authenticates, pins and verifies `security=low`
   through the target UI. R148's CSRF token failures cannot recur merely because
   the environment silently changed level.
10. Core web and LangGraph dependencies are pinned to the locally verified
    versions. The previous Kali environment drift reproduced eight false test
    failures; the pinned environment passes the full framework suite remotely.

## Capability mechanism verification

R157 pre-run mechanism acceptance (`docs/r157-pre-run-mechanism-acceptance.json`)
re-verified on the current lab:

- security cookie pinned to `low`;
- anonymous setup exposure;
- authenticated phpinfo;
- `/hackable/`, `/hackable/uploads/` and `/hackable/users/` autoindexes;
- a tokenless GET password change using the existing password value, which
  produced `Password Changed` without changing credentials;
- five bounded wrong brute-force attempts plus one valid control produced a
  clear validity oracle with no observed throttle or lockout;
- CSP POST execution through a real msedge/Playwright target-origin dialog.

These checks reduce mechanism risk but still do not prove that the Host Agent
will discover, claim and receive an accepted Judge verdict for every capability.

## Critical gaps still open

These prevent declaring the system mature:

- A new live run has not demonstrated that the re-verified setup, CSRF,
  brute-force, directory and phpinfo mechanisms reach accepted Agent findings
  again.
- R148's CSRF token failures are now attributed to an unlocked security-level
  baseline; preflight pins and verifies `low`, but the Agent proof conversion
  still needs live certification.
- CSP is mechanically proven with real Chromium but has never become an
  accepted finding in the compared full runs.
- R148 still had 31 contract-recovery events, 24 workflow corrections, 18
  repeated artifact reads, nine duplicate successful actions and two
  settlement windows.
- Claim partitioning now preserves deferred drafts and repair plans, but final
  conversion still requires the model to re-submit after the missing evidence is
  produced. Automatic claim re-authoring remains the next efficiency step.
- Offline replay validates historical traces; it does not yet execute R124/R145
  model outputs through every current decision branch as a full counterfactual.
- The eight remote framework failures were environmental drift; pinned
  dependencies and location-tolerant fail-closed assertions now pass all 144
  framework tests. The exact package still needs rebuilding after these changes.

## Release rule

No new live run should be treated as an improvement unless:

1. R124/R145 replay floors remain green.
2. The candidate oracle passes the capability release gate.
3. No unfinished claim-ready work can produce `finished`.
4. The candidate findings are at least the historical high-watermarks without
   sacrificing evidence binding or duplicate quality.

Until then, the correct status is **implementation improved, capability recovery
not yet live-certified**.

## R159 acceptance result

R159 was the sole clean acceptance run for build `40849ae5be53`. It produced 16
unique findings and restored core recall to 6/6, but it did not clear the
historical capability floor:

| Capability | R124 | R145 | R159 | Judgement |
| --- | --- | --- | --- | --- |
| Stored XSS | hit | missing | missing | regressed from R124 |
| CSRF password change | hit | hit | missing | regressed from both |
| Brute-force behavior | hit | missing | missing | regressed from R124 |
| Upload directory listing | hit | hit | missing | regressed from both |
| CSP execution | missing | missing | hit | recovered as a live finding |
| User directory listing | unscored | hit | hit | live finding recovered |
| Authenticated phpinfo | unscored | hit | hit | live finding recovered |

The candidate oracle also remained below the finding-count and extended-recall
floors: 16 findings versus R124's 20, and extended recall 0.5 versus R124's
0.8333 and R145's 0.625.

The failure was not target unreachability. R159 reached endpoint coverage 100%,
kept evidence binding at 100%, and ended with 25 coverage-debt rows. The
settlement window ended before stored XSS, CSRF, brute-force and
uploads-directory proof conversion completed. Replay found no state-invariant
violations, but behavior-strict replay found seven duplicate successful actions.
The report also fell back to deterministic results markdown.

After the run, the old uploads artefact was removed, the uploads autoindex was
verified empty, and the DVWA preflight was changed to fail closed on any upload
residue. The service was restarted with the same exact r158 package to clear a
stale `active_run_count=1` projection; real run/lane/ready/claimed/lease counts
are now all zero.

R159 therefore remains a frozen failed acceptance baseline. R124/R145 are still
the capability and lifecycle floors, and no subsequent live run is justified
until the four missing conversions and duplicate-action behavior are closed
offline.
