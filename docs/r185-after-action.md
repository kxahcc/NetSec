# R185 clean acceptance run

## Result

- Engagement: `eng_27692114a576460aaeb9`
- Host run: `host_asset_url_bafd3a744caf88caff06_handoff_d35d06b249ae0c6e`
- Build: `1b00a3804b5d25bb6ea7bdee9b0c5899341f6fc5`
- Terminal: Host `succeeded`, target loop `finished`
- Report: complete draft, no active tasks, no active leases, `report_pending=false`
- Findings: 13 unique, evidence-bound 13/13
- Core recall: 5/6
- Extended recall: 3/8
- Cache: 88.03%
- Turns: 112
- Host model calls: 127
- Scorecard: 0.7347 / FAIL

This run proves normal terminal closure and report completion on the new build. It does not
replace R124's 20-finding capability high-watermark and is not eligible for stage lock.

## Finding pace

R124 produced 20 findings in 117 Host turns (5.85 turns/finding). R181 produced 17 in 113
turns (6.65 turns/finding). R185 produced 13 in 112 turns (8.62 turns/finding). The run was
therefore moderately slower than both historical baselines, despite completing normally.

## What improved

- No final `budget_exhausted`; settlement closed as a truthful partial result.
- Report Writer and terminal lifecycle completed with no active task or lease.
- Artifact parseability was 1.0.
- Host evidence binding remained 100%.
- Duplicate tool-call ratio was 0.

## Remaining gaps

Missing oracle capabilities: setup exposure, stored XSS, CSRF password change, module-level
weak-ID, CSP bypass and user-directory listing. The run also had 23 residual coverage debts,
21 observed contract failures and 9 decision-loop breakers. Two durable mutations remained
unresolved at close.

The strongest newly observed implementation issue was mutation recovery provenance: an
HTTP state-change transaction retained endpoints and cleanup status but not the exact
change/readback/rollback requests needed for later repair. The run recovered enough evidence
to close, but model turns were spent reconstructing request details. The fix preserves
redacted workflow requests and artifact references on every durable mutation record.

## Post-R185 deterministic fixes

The frozen trace exposed three additional mechanisms that can be repaired without target
special-casing:

1. Provider wrappers may be nested more than once. A self-identifying dynamic wrapper is now
   peeled recursively at the provider boundary until the real tool schema is reached.
2. Repeated claim-scope failures are tracked by exact obligation. The second failure exposes
   one conservative platform-projected draft made only from already-cited evidence; the second
   or third failure cannot reopen an unbounded free-form repair loop.
3. A state-change workflow now rejects its rollback plan before mutation when the post-rollback
   readback cannot prove removal of the post-change marker or restoration of the complete
   baseline identity. This specifically prevents a rollback that merely writes a second marker.
4. Resource-finding identity no longer treats the first PoC request as the vulnerability
   subject. R185's accepted `setup.php` disclosure had been projected as `/index.php` because
   the PoC authenticated there first; frozen trace replay now retains `/setup.php`.
5. Claim-ready opportunities sort before unready exploration opportunities in the bounded
   prompt, preventing actionable directory/evidence findings from being crowded out by lower
   value unready observations. A broad directory claim also no longer consumes a distinct
   sibling directory merely because both cite one shared evidence reference; frozen R185 state
   now keeps `/hackable/users` as a claim-ready info-disclosure opportunity.

These fixes target the R185 turn sink rather than its target URL. They do not alter the frozen
R185 live result.

## Decision

R185 is a successful run and can be used as a clean terminal-lifecycle baseline. It is not a
capability acceptance success. The branch must not be stage-locked until a subsequent
authorized run meets the unchanged R124/R145 capability floor and the remaining mutation,
contract and efficiency gaps are closed.
