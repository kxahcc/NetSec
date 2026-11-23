# R161 DVWA clean acceptance run and root-cause closure

## Run identity and result

- Engagement: `eng_r161_dvwa_20261123`
- Runtime build: `5ac41c440b8609eb634a5efac94fbdae1060df1b`
- Host run: `host_asset_url_798054e338c75cb22395_handoff_8eeccdbe112386c5`
- Live runs started: **1**. No rerun or replacement run was started.
- Host terminal status: **failed**
- Failure: `host_target_loop_failed:HostPreflightError:host_finish_preflight_failed:unknown_terminal_evidence`
- Acceptance scorecard: **0.61 / FAIL**

This run is a frozen failed baseline. The post-run fixes below are offline and
contract-verified, not retroactive proof that R161 succeeded.

## Positive readings preserved from R161

- Canonical ledger: 18 findings across 9 classes.
- Evidence binding: 100%.
- Replay state invariants: PASS, no recorded invariant violation.
- Browser, state-change and target execution capabilities were actually used.
- Upload cleanup and independent readback evidence were present.
- The run found command injection, SQL injection, reflected/stored/DOM XSS,
  file inclusion, upload, CSRF, brute-force and weak-session evidence.

The original external oracle reported zero confirmed findings only because the
persisted report exposed four web candidates and omitted the 18 canonical Host
rows. The oracle result is preserved unchanged rather than rewritten.

## R161 failures and root causes

### 1. Terminal evidence reference failed the finish preflight

Settlement terminalized a brute-force obligation, but retained a truncated
evidence id that was not present in the Host evidence ledger. Finish preflight
therefore failed on `unknown_terminal_evidence` even though the run had already
reached a truthful end state.

Fix:

- terminalization now validates every cited reference against the authoritative
  evidence ids and aliases;
- unknown references are removed from the terminal obligation and recorded in
  `dropped_unknown_evidence_refs` for audit;
- a fail-first regression covers the R161 truncated-reference shape.

### 2. Report projection discarded the last complete Host ledger

The newest workboard event carried the final obligation and scalar ledger
readings but not the finding rows. Report generation read only that newest
payload, treated its missing collections as empty, and published 0 Host
findings beside `domain_finding_count=18`.

Fix:

- report generation now joins the newest workboard event to the newest complete
  report projection for the same Host run;
- latest scalar counts remain authoritative without erasing older complete rows;
- the terminal completion callback now freezes a full canonical
  `host.report.snapshot_recorded` event, including failure and budget terminals,
  so future reports do not depend on finding the last verify event.

Offline counterfactual replay of the frozen R161 ledger through the fixed
projection is frozen in `docs/r161-counterfactual-oracle.json` and yields:

- 18 canonical rows -> 18 report-confirmed rows;
- 18 unique findings, 0 duplicates;
- core recall `5/6 = 0.8333` (passes the external 0.8 floor);
- extended recall `6/8 = 0.75`;
- evidence binding `100%`;
- surface observations misclassified as findings: 0.

Still absent from the R161 evidence itself: setup exposure, CSP bypass and the
`/hackable/users/` directory listing. The projection fix does not invent them.

### 3. Failed terminal task retained an active lease

The worker marked its Host task `failed` before the scheduler closed the run.
Terminal closure considered only non-terminal tasks, so it released neither the
task lease nor the durable lease row. The result was the impossible pair
`active task=0, active lease=1`.

Fix:

- runtime now exposes the full run-owned task view separately from the open-work
  view;
- terminal closure releases leases on already-terminal tasks while preserving
  their `failed` outcome instead of rewriting it to `cancelled`;
- a fail-first regression reproduces the R161 ordering and asserts released
  leases plus a preserved terminal status.

## Remaining R161 behavior gaps

These are not hidden by the three root-cause fixes:

- `http_state_change_workflow`: 22 calls, 6 successful, 15 failed;
- 21 model-contract failures and 15 failed tool calls;
- 8 duplicate successful actions and 6 `all_payloads_matched` intruder runs;
- endpoint coverage 66.1%, 11 discovered endpoints unvisited and 39 debt rows;
- prompt median 74,399 tokens, cache 88.13% on the replay/88.43% scorecard;
- missing setup exposure, CSP bypass and user-directory evidence.

They remain release blockers for broad maturity even though the report/oracle
split and terminal lifecycle defects are now closed.

## Verification

Targeted Host/report/runtime/oracle/scorecard/replay suites:

```text
681 passed in 98.20s
```

Full regression after the post-R161 fixes:

```text
unit:          4561 passed, 4 skipped
guard:         170 passed
acceptance:    264 passed
frontend:      typecheck/build/i18n/run-vocabulary/bundle budget passed
ruff/compile:  passed
```

The exact-package and remote Kali gates have **not** been rerun for the post-R161
working tree. No further live run is authorized by this document.
