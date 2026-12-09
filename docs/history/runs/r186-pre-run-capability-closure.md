# R186 pre-run capability closure

Date: 2026-12-04

Status: offline closure only; no live run was started.

## Why capability regressed

The R124 -> R185 degradation was not primarily model variance. Current replay
code was suppressing evidence that a historical Judge had already accepted:

1. `build_canonical_domain_ledger()` demoted every accepted verdict with a
   non-empty `missing` list. Historical Judges used `missing` for both blocking
   gaps and non-blocking limitations. Seven valid R124 capabilities disappeared
   because the projection layer overruled the terminal Judge decision.
2. Resource-level finding identity could be rewritten to whichever URL appeared
   most often in report prose. A weak-session finding at the origin could become
   `/vulnerabilities/xss_r/`, and parent/child directory findings could collapse
   into one URL.
3. Host and generic tool-evidence paths used different CSRF rules. The Host path
   emitted `csrf_state_change` for a same-site tokenless transaction, while the
   generic contract correctly required a cross-site ambient-session proof.
4. Weak identifier sequences had no typed evidence kind, so a generated,
   predictable ID sequence could not survive as claim-ready evidence.
5. CSP policy observations had no typed fact and could not route the model from
   a GET observation to the already observed POST proof lane.

## Implemented closure

- Added `scripts/capability_counterfactual_replay.py`. It discards frozen
  findings, replays accepted finding verdicts through the current canonical
  reducer, and requires every accepted verdict to remain represented.
- The counterfactual gate now projects R124 `20 -> 20` and R145 `16 -> 16` with
  no missing accepted verdict.
- Accepted Judge verdicts remain authoritative; limitation text no longer
  silently changes an accepted verdict back to `needs_evidence`.
- An accepted finding with no target-bound evidence still fails closed and
  creates `finding_contract` debt.
- Exact proved directory subjects are preserved when the response names parent,
  sibling and child directories. Weak-session findings remain bound to the
  authenticated origin rather than a demonstration page.
- CSRF evidence now requires `cross_site_verified`, `csrf_verified` or
  `same_site_cross_request_verified`, plus change, independent readback and
  verified restoration, in both Host and generic tool paths.
- Added `session_identifier_sequence_observation` for verified or structurally
  predictable target-issued ID sequences. A landing page or random ID list does
  not emit that fact.
- Added `csp_policy_observation`. CSP responses retain a proof opportunity, and
  the existing reconciliation layer binds it to the observed POST form/input
  instead of leaving the model on a dead upload route.
- Added the historical capability counterfactual and stored-XSS restoration
  failures to the holdout/release gate.

## Verification evidence

- Capability counterfactual: PASS, R124 `20/20`, R145 `16/16`.
- Canonical ledger + historical capability floor: `78 passed`.
- Full `test_host_target_agent_loop.py`: `504 passed`.
- Proof plan, Host coverage and tool evidence contracts: PASS.
- Holdout gate suite: `97 passed`; the report is marked dirty only because this
  execution occurred before the source changes were committed and pushed.
- Python compileall: PASS.

## Remaining empirical work

The following still require target interaction in the eventual authorized
acceptance run and are not claimed as live-proven:

- CSRF cross-site delivery against a real reversible state object.
- CSP execution through an observed policy-allowed same-origin helper path.
- Weak-ID generation, sequence observation and model-owned claim conversion.
- Stored-XSS persisted write, exact-sink browser execution and verified cleanup.
- Efficient discovery/proof behavior at the historical finding floor.

This document does not authorize a live run. The exact clean commit still must
pass the full unit, guard, deterministic replay, holdout, regression and pre-run
release gates.
