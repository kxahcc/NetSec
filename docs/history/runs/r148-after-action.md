# R148 clean acceptance: result, fixes and residual gaps

## Result

- Engagement: `eng_r148_dvwa_20261122`
- Build: `c35c601d6b0b55d12dc2959321d21d748fdb5bdf`
- Host run: `host_asset_url_bafd3a744caf88caff06_handoff_3573da0b55791bad`
- Host terminal: `succeeded / finished`
- Findings: 13 unique confirmed, 8 classes
- Core recall: 5/6
- Extended recall: 2/8
- Evidence binding: 100%
- Endpoint coverage: 91.49%
- Cache: 87.56%
- Prompt median: 82,384 overall; 135,057 Host
- Canonical turns / Host calls: 115 / 131
- Tool calls: 179
- Coverage debt: 27
- Scorecard: 0.7041 / FAIL

The run recovered SQL injection, reflected/stored/DOM XSS, unrestricted upload,
command injection, file inclusion, brute-force credential behavior and weak session
cookies. It also produced unscored findings for blind SQLi, DOM XSS, config autoindex
and bounded credential testing. The DVWA oracle remains narrower than the Agent's full
evidence set.

## New deterministic defects found by R148

### Results Writer missing the new execution-integrity section

The Results Writer batched path did not include `执行完整性与目标影响` in its generated
narrative sections, while validation required the heading. Results generation therefore
fell back to deterministic markdown. The section list, heading map and exact failure facts
are now part of the batched Writer contract.

### Terminal task lease leaked

`HostRunScheduler._close_run_owned_tasks()` cancelled the task but did not release an active
lease. A watchdog/re-lease race left the terminal Host task with an active lease after the
run succeeded. Terminal closure now releases the lease, persists the released lease and
emits `agent_runtime.task_released` atomically with task closure.

### Claim class contradicted its structured CWE

One accepted row was labelled `xss` while its report fields and CWE-1004 described a missing
HttpOnly session cookie, and the description explicitly said no attacker-controlled script
executed. Claims now fail closed for repair when the claim class conflicts with a known
structured CWE class. Unknown/custom classes remain representable.

## Residual capability gaps

### Post-run regression diagnosis

Two deterministic conversion defects explain why target evidence did not become
findings:

- both Host and generic worker session helpers attached a saved browser session
  even when the model explicitly requested `auth_mode=anonymous|none`. Turn
  12-19 therefore failed the anonymous disclosure proof lane repeatedly despite
  target-bound config/setup/phpinfo responses. Explicit anonymous/none is now a
  hard no-session boundary; contradictory explicit cookies remain credentialed.
- the hard-cap context projection reduced coverage debt to kind/target/class/
  reason and discarded evidence refs, method, parameter and basis. Turn 115
  explicitly reported that these details had been dropped. Debt projection now
  retains an executable identity and up to six evidence refs while preserving
  the existing prompt cap by shortening description-only strings.

The full baseline comparison and remaining-gap classification are in
`docs/r148-regression-analysis.md`. The related affected suite is
`605 passed`, guard is `170 passed`, full unit is `4523 passed, 4 skipped`, and
Ruff/compileall/diff check pass. This remains an offline gate; no replacement
live run has been started.

The follow-up proof-liveness changes add executable release guards:

- `scripts/capability_release_gate.py` fails any candidate below R124/R145;
- claim-ready obligations/opportunities make `safe_to_finish=false`;
- deferred claims expose an executable `repair_plan`;
- unresolved settlement work ends as `budget_exhausted`, never false `finished`;
- ready proof suspends competing breadth/fairness checkpoints.

The combined related suite is `773 passed`; guard remains `170 passed`; the full
unit suite is `4530 passed, 4 skipped`.

Implementation commit `f7847290c529` was packaged as
`netsec-agent-v2-phase-r-v2-f7847290c.zip` (`SHA256
be1b40284f8d292fcd8976987107d7e06ac2bc61f70494268e62dba94bf844ec`) and deployed
to Kali r157. Strict-clean passed and the Host/context/worker/high-watermark
suite passed `614` tests. The service is clean, idle, on the fixed
`deepseek-flash` 1M/900K profile, with a successful live provider probe.

- Core missing: setup exposure reached evidence-backed claim materialisation but remained
  `not_attempted` when tools froze; one cookie-free readback was needed.
- Extended missing: CSRF, brute endpoint binding, CSP, authenticated phpinfo,
  uploads-directory and users-directory findings were not claimed before finish.
- 27 debt: 7 evidence triage, 7 mechanism, 8 proof, 2 endpoint visit, 2 mutation and
  1 surface review.
- 31 contract failures, 24 workflow corrections, 18 repeated artifact reads, 9 duplicate
  successful calls and two settlement windows materially reduced productive throughput.
- 115 turns / 131 Host calls remain far above the mature budget. Prompt median and cache
  remain below target.

These are not all fixed by the two deterministic repairs above. A new live run is still
blocked until the claim/settlement and throughput gaps are addressed offline.

## Post-run cleanup

The leaked R148 lease was explicitly released after the acceptance result was frozen. No
second run was started.

Frozen-source verification after these repairs: full unit `4522 passed, 4 skipped`;
guard `170 passed`; affected Host/Writer/scheduler/daemon aggregation `549 passed`;
Ruff, compileall and `git diff --check` passed.

The repaired runtime was then packaged and deployed as commit
`757e94c887638f69a6c30724a5caada4b1049245`: archive
`netsec-agent-v2-phase-r-v2-757e94c88.zip`, SHA256
`a0fb940a11bddc9d3e982e9c396dbcec423b43bbc3035af732b35e3bc94aed15`.
Kali release `/home/kali/netsec-releases/r155/package` passed strict-clean and the same-package
affected suite (`549 passed`). The live service reports dirty=false, worker running and no active workload.

The subsequent regression fix is commit
`183abc0398496dead48c62e6dca2f2e44aeaeb14`. Its exact package
`netsec-agent-v2-phase-r-v2-183abc039.zip` has SHA256
`0b01adb1a2d90d25b51708b4bbfcd486241f1a74cc0dd892a277a8d827306343`.
Kali r156 passed strict-clean verification and the same-package
Host/context/worker suite (`605 passed`). The running service reports commit
`183abc039849`, dirty=false, worker running, zero active workload, the fixed
`deepseek_official / deepseek-flash` model, 1M/900K context profile and a
successful live provider probe. No live run was started.

Artifacts: `docs/r148-acceptance-scorecard.*`, `docs/r148-dvwa-oracle.json`,
`docs/r148-contract-replay.json`, `docs/r148-host-contract-trace.json.gz` and
`docs/r148-behavior-trace.json.gz`.
