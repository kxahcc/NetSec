# Phase 6: API and Frontend Migration

Authority: root `最终改进方案.md`, Phase 6.

## Read-only V3 API

The control plane exposes:

- run collection and `RunViewModel`;
- cursor-based timeline;
- evidence;
- artifacts;
- report;
- V2 compatibility projection.

The V2 compatibility facade is computed from V3 events. It is not a second
authority and cannot write V3 state.

## Frontend boundary

Task Center and Cockpit consume one `RuntimeV3RunPanel` fed by
`RuntimeV3RunViewModel`. The panel exposes summary, timeline, evidence,
artifacts and report. It does not import obligation, debt, settlement or
hypothesis contracts.

Tasks without `metadata.runtime_v3_run_id` remain on the existing V2 read path.
This preserves old task viewing while avoiding dual execution authority.

## Exit gate

Phase 6 is `passed` only when V3 API/facade tests, frontend typecheck/build,
cross-version compatibility guards and the clean-commit release regression pass.
Default execution remains V2 until Phase 8.
