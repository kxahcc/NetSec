# R161 gap inventory and closure status

This document separates three things that were previously mixed together:

1. deterministic defects that can be fixed offline;
2. evidence that R161 never collected and therefore cannot be invented;
3. release-gate targets that still require a new live run.

No item below upgrades the frozen R161 result. The original run remains
`failed`, scorecard `0.61 / FAIL`, original oracle `0`.

## Why R161 had 18 findings instead of 20

The 20 is a finding-count high-watermark, not a complete definition of target
coverage. R161's canonical ledger had 18 unique findings and no duplicate
finding. Against the frozen R124 surface list, it was missing:

- `/setup.php` anonymous setup exposure;
- `/hackable/users/` directory exposure;
- `/hackable/flags/` directory exposure;
- `/config/` configuration/source exposure;
- `/vulnerabilities/sqli_blind/` blind SQL injection;
- `/vulnerabilities/csp/source/jsonp.php` CSP/JSONP bypass;
- an additional `auth` projection for brute force;
- an additional `weak_session` projection at `/index.php`;
- an additional uploaded-HTML/XSS projection below `/hackable/uploads/`.

Several are projection variants of one mechanism; the count difference alone is
not a quality metric. The capability-level gaps were setup, CSP and user-directory
listing. R161 also lacked blind SQLi evidence even though it discovered the page.

## Deterministic defects closed after R161

| Area | R161 failure | Root mechanism | Implemented closure |
|---|---|---|---|
| Finish lifecycle | unknown truncated terminal evidence killed the run | terminal obligation retained a ref absent from the evidence ledger | terminalization validates id/alias, removes impossible refs and records them |
| Report projection | 18 canonical findings, 0 in the external oracle | newest workboard event had no finding rows and erased the older complete projection | report joins newest scalar state to newest compatible projection for the same run |
| Terminal snapshot | failure could occur before the graph `finish` node | no full ledger snapshot on failed/budget callbacks | terminal callback emits a frozen canonical snapshot event |
| Lease lifecycle | `active task=0`, `active lease=1` | closed only open tasks; terminal tasks with active leases were skipped | run-owned task closure releases terminal leases while preserving status |
| Stored XSS proof | write succeeded and Chromium executed, but change was marked failed because the response did not echo the marker | response text was the only accepted state-change oracle | independent browser execution plus accepted transport now proves the change; rollback/restoration remain mandatory |
| Credential baseline | CAPTCHA/CSRF proof rejected as `credential_baseline_readback_mismatch` | only one side was normalized to a read-only oracle | both baseline and post-rollback readback share one canonical read-only transport; only credential fields are removed |
| Upload cleanup | durable uploads remained unresolved after successful readback | multipart workflow had no baseline for the artifact URL | workflow synthesizes a pre-upload absence baseline from the exact artifact readback path |
| Endpoint coverage | 11 discovered GET endpoints were never visited | endpoint debts relied entirely on the model choosing every safe page | bounded same-origin GET observation sweep, max 4/turn and 24/run, skipped on mutation/settlement turns |
| Script surfaces | CSP helper not discovered | HTML `<script src>` references were not projected as observed surfaces | same-origin script sources become evidence-bound GET surfaces |
| JSONP/CSP | callback-selected JavaScript had no typed opportunity | script callback responses were treated as ordinary HTTP text | JSONP callback response now creates a typed XSS evidence opportunity; browser execution is still required |
| Intruder ambiguity | six `all_payloads_matched` runs counted as successful tools | no differential could still return transport status `success` | all-matches ambiguity is now a failed/inconclusive execution and cannot enter the validity lane |
| Control/action mix | control and target calls in one provider turn caused a contract repair | worker rejected a recoverable ordering choice | target observation executes first; control intent is deferred and recorded |
| Disposition schema | `tested_surface` rejected | alias table missing a common model spelling | normalized to `tested` |
| Applicability schema | descriptive/blank subjects caused repeated repair | human text was required to be an input name | class-backed descriptive subjects become resource dispositions; blank endpoint rows are skipped |
| Claim class binding | `auth` submitted against exact `brute_force` obligation repaired repeatedly | exact surface and parameter were correct but class wording differed | related class families bind to the obligation's canonical class; unrelated classes still fail closed |
| Truncated claim refs | claim repeatedly deferred after an internally truncated evidence id | no unique-prefix reconciliation at claim intake | a unique truncated known ref is expanded to its full id; genuinely unknown refs still fail closed |

## R161 debt closure projected by these mechanisms

| Debt | R161 count | Expected disposition after closure |
|---|---:|---|
| endpoint_visit | 11 | safe GET sweep directly observes users/flags/js/css/includes/DBMS pages |
| surface_review | 9 | CAPTCHA workflow and parsed script/input surfaces gain actionable observations; unresolved proof still remains debt |
| mechanism | 6 | stored XSS, CAPTCHA credential change, CSP script source and brute-force endpoint now have concrete lanes |
| mutation | 5 | upload workflows gain an exact absence baseline; successful rollback + readback can reconcile restoration |
| proof | 4 | blind SQLi/CSP/brute still need their lane-specific live evidence; they are not auto-accepted |
| evidence_triage | 4 | directory/setup/script/JSONP observations become typed opportunities instead of unclassified HTTP rows |

## Items that cannot be honestly closed offline

- Blind SQL injection still requires a target truth/control differential.
- CSP still requires browser execution at the consumer sink; discovering the
  JSONP helper is not, by itself, proof of execution.
- A missing setup/user/config surface must be requested from the target first.
  The new sweep does that automatically, but the response can only be obtained
  in a live target session.
- Tool-repair ratio, skill attribution and duplicate-action behavior need model
  behavior in a new trace. Contract tests can prevent known invalid shapes, but
  they cannot fabricate model decisions.
- The prompt median remains high because the 1M provider profile intentionally
  keeps an append-only transcript up to the product watermark. Reducing it is a
  context architecture task and must not be solved by silently lowering the
  provider or transcript watermark.

## Current verification

Cross-domain Host/tool/replay/oracle/scorecard regression:

```text
668 passed
```

Full regression after the gap fixes:

```text
unit:          4576 passed, 4 skipped
guard:         170 passed
acceptance:    265 passed
frontend:      typecheck/build/i18n/run-vocabulary/bundle budget passed
ruff/compile:  passed
```

Exact-package verification, Kali deployment and a new live acceptance run have
not been performed for this working tree.
