# Phase 6: API and Frontend Migration

Authority: root `最终改进方案.md`, Phase 6.

## Read-only V3 API

The control plane exposes:

- run collection and `RunViewModel`;
- cursor-based timeline;
- evidence;
- artifacts;
- report.

The former V2 compatibility projection has been deleted. It was unused by the
active frontend and preserved a second presentation contract that could drift
from `RuntimeV3RunViewModel`.

## Frontend boundary

Task Center and Cockpit consume one `RuntimeV3RunPanel` fed by
`RuntimeV3RunViewModel`. The panel exposes summary, timeline, evidence,
artifacts and report. It does not import obligation, debt, settlement or
hypothesis contracts.

New execution is V3-only. Historical runs may remain as read-only migration
data, but no active frontend or API may use them to define the V3 model surface.
Active product tasks are linked by `metadata.runtime_v3_run_id`.

## Exit gate

Phase 6 is `passed` only when V3 API tests, frontend typecheck/build,
no-compatibility guards and the clean-commit release regression pass.
