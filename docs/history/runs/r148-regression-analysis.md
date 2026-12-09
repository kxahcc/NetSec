# R148 regression analysis

## Conclusion

R148 is not a loss of basic target-exploration capability. It is a conversion
regression between evidence, claim submission and settlement:

- the model still found 13 unique findings and recovered five of six core DVWA
  capabilities;
- evidence binding remained 100% and endpoint coverage remained 91.49%;
- the run naturally ended as `succeeded / finished`, without the earlier R147
  runtime crash or R124 budget exhaustion;
- compared with R145, however, turns, model calls, artifact rereads, debt and
  settlement work all increased while confirmed findings fell from 16 to 13.

The regression was therefore concentrated in proof completion and terminal
conversion, not in whether the Agent could observe the target.

## Baseline comparison

| Run | Findings | Classes | Core recall | Extended recall | Turns | Calls | Tool calls | Cache | Evidence |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| R124 | 20 | 9 | 6/6 | 5/6 | 117 | 148 | 208 | 89.83% | 100% |
| R141 | 15 | 9 | 6/6 | 5/6 | 103 | 117 | 162 | 92.20% | 100% |
| R145 | 16 | 8 | 6/6 | 5/8 | 110 | 122 | 155 | 86.49% | 100% |
| R146 | 12 | 7 | 6/6 | 2/8 | 102 | 117 | 160 | 88.37% | 100% |
| R147 | 6 | 3 | 3/6 | 1/8 | 22* | 26* | 79 | 77.43% | 100% |
| R148 | 13 | 8 | 5/6 | 2/8 | 115 | 131 | 179 | 87.56% | 100% |

\* R147 failed early after a deterministic URL parser crash; it is not a valid
capability comparison except as evidence that the prior build was not stable.

Compared with R145, R148 used 15% more tool calls and read artifacts repeatedly
18 times versus 7 times. Coverage-lane starvation age reached 14 versus 0.
Those extra operations did not produce more findings.

Machine-readable high-watermark comparisons are stored in
`docs/r148-oracle-regression-vs-r124.json` and
`docs/r148-oracle-regression-vs-r145.json`. Both fail: setup exposure, CSRF,
brute-force, and directory exposure were true capabilities already demonstrated
in the older runs, not merely lenient classifications that stricter gates
should remove.

## Why the “better” architecture regressed recall

The regression is a direct consequence of optimizing several proxies without
making capability preservation the first release gate:

1. **Correctness checks were allowed to become execution blockers.** A claim
   that failed a transport/proof check was cooled down or held in `testing`.
   The system treated “contract not yet valid” as a reason to stop advancing
   that proof lane, instead of preserving the candidate and automatically
   planning the missing request. Correctness improved while proof liveness fell.
2. **State projection and transport mutation changed proof semantics.** Anonymous
   reads became credentialed, and compressed debt rows lost evidence identity.
   The system still possessed the evidence, but the model-facing contract no
   longer represented it correctly.
3. **Settlement was optimized as a stopping condition.** A model-authored
   truthful partial finish could end the Host session with claim-ready work
   still moving into `testing`/proof debt. This made the terminal state cleaner
   while leaving real findings unclaimed.
4. **Coverage fairness competed with proof progress.** Breadth checkpoints,
   cooldowns and claim-repair turns consumed work that older runs used for
   direct proof. R148 had 179 tool calls but fewer successful findings than
   R145's 155.
5. **The high-watermark regression was measured but not enforced as a hard
   pre-run gate.** R145 was already below R124's 20 findings and extended recall,
   yet later live runs continued. The team fixed individual symptoms instead of
   stopping at the capability regression.

The result is non-monotonic because the changes optimized different objectives:
R124 maximized exploration/proof under a looser completion contract; later
versions optimized state invariants, evidence precision, normal termination and
prompt size. Those are important, but they are constraints around the product,
not substitutes for discovery recall. A release must satisfy both: preserve all
historical true capabilities, then improve precision/state/cost.

## Implemented release guards

The five causes above now have executable guards:

1. **Capability high-watermark gate.** `scripts/capability_release_gate.py`
   compares a candidate against R124 and R145 and exits non-zero on any lost
   capability or count/recall regression. `scripts/run_acceptance.ps1` accepts
   `-CandidateOracle` and runs this gate. R148 is permanently classified as a
   failure baseline.
2. **Evidence candidate durability.** Strong tool evidence still creates a
   typed opportunity and model-editable candidate draft automatically. The
   settlement reading now includes the exact claim-ready obligation/opportunity
   IDs and cannot report `safe_to_finish=true` while either queue is non-empty.
3. **Deterministic proof repair.** Deferred obligations expose
   `claim_contract_gap` plus a `repair_plan` containing required/one-of evidence
   kinds, evidence shape and candidate tools. The next action no longer depends
   on rediscovering why the claim was deferred.
4. **No false successful completion.** A model finish is rejected while
   claim-ready work remains and another settlement turn exists. At the end of
   the bounded settlement window, unresolved work is reported as
   `budget_exhausted`, not `finished`. The old
   `terminal_guard_finished_partial=true` success projection is removed.
5. **Proof before optional breadth.** While a claim or opportunity is ready,
   coverage-lane and exploration-switch checkpoints are suspended for that
   decision. Durable breadth debt remains canonical and resumes after the ready
   proof is converted.

These guards close the architectural failure mode; they do not assert that the
next live run will automatically recover every historical vuln. That still
requires the candidate oracle to pass the high-watermark gate.

## Confirmed primary causes

### 1. Explicit anonymous requests were converted into authenticated requests

`HostTargetWorker.prepare_tool_call()` automatically attached the newest browser
session to cookie-capable tools. It ignored an explicit
`auth_mode=anonymous|none` contract. The generic worker had the same behavior in
`_apply_browser_session_to_tool_call()`.

R148 turns 12-19 show the resulting loop directly: the model requested anonymous
reads, the target returned setup/config content, but typed evidence did not
establish an anonymous request lane. The claim gate therefore returned
`info_disclosure_unauthenticated_claim_requires_anonymous_request` repeatedly.
This is why `setup.php`, `config.inc.php.bak`, `config.inc.php.dist` and
`phpinfo.php` had target evidence but remained unresolved at finish.

The fix makes explicit anonymous/none a hard boundary in both attachment paths.
The Host worker and generic worker no longer inject a saved cookie, and typed
provenance records `explicit_anonymous_request`. If an explicit cookie is also
present, the contradiction remains credentialed and fail-closed.

### 2. Hard-cap context projection erased the facts required to settle debt

The typed workboard retained the evidence, but the last-resort context
projection reduced each coverage-debt row to `kind`, `target`, `class`,
`effect_kind` and `reason`. It removed `evidence_refs`, `method`, `parameter`
and `basis`.

R148 turn 115 states this failure explicitly: settlement triage needed the
recorded observation details, but those rows had been dropped from the compacted
turn, so the model could only preserve partial debt. The durable ledger was
complete; the model-facing projection was not actionable.

The fix preserves compact action identity and up to six evidence refs in debt
rows, including under the last-resort hard cap. Tight prompt caps remain intact
by shortening only display strings; the ledger and evidence pointers are not
rewritten.

## Remaining gaps

The two fixes above close the causes directly observed in R148, but they do not
prove the full runtime is mature:

- six R148 evidence-backed claims still reached tools-frozen settlement without
  a Judge terminal state;
- two upload mutation debts were still present at `finished`;
- R148 had 31 contract-recovery events, 24 workflow corrections, 18 repeated
  artifact reads, nine duplicate successful actions and two settlement windows;
- CSRF, CSP, brute-force claim promotion, authenticated phpinfo and directory
  findings still require offline contract and replay closure;
- no new live run has certified these fixes.

## Why optimization reduced observed results

The recent changes reduced prompt footprint and tightened proof contracts, but
two optimizations silently removed information needed by executable semantics:

- session reuse optimization overrode an explicit auth choice;
- context compaction optimization removed evidence identity from debt rows.

That created a stable failure pattern: strong observations existed, but the
Agent could neither execute the missing anonymous control nor later triage the
debt accurately. The system became more conservative and more verbose without
becoming more successful. The correct optimization boundary is now explicit:
transport may reuse auth only when the tool contract permits it, and prompt
compression may shorten descriptions but must never remove the identifiers
needed to execute or settle the work.

## Verification in this change

- fail-first anonymous/no-session tests: pass;
- last-resort debt projection regression: pass;
- related Host/context/worker aggregation: `605 passed`;
- guard suite: `170 passed`;
- full unit suite: `4523 passed, 4 skipped`;
- Ruff, compileall and `git diff --check`: pass.

This is an offline implementation gate only. It is **NO-GO for another live run**
until the remaining claim/settlement, mutation-cleanup and replay gaps are
closed and the exact package is deployed.
