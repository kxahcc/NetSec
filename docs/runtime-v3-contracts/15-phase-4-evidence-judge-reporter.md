# Phase 4: Evidence, Judge and Reporter

Authority: `docs/design/runtime-v3-authoritative-design.md`, Phase 4 and Chapter 12.

## Scope

Phase 4 creates one auditable chain:

```
observation -> normalized evidence -> semantic claim -> Judge verdict
-> canonical finding -> report provenance
```

The model submits only a natural-language claim plus evidence IDs through the
existing `observation` action. It does not submit finding IDs, verdict IDs or a
report schema.

## Required behavior

- successful target-bound observations normalize into evidence records;
- artifact-backed observations retain artifact hash/URI provenance;
- human-facing observation/evidence summaries are concise, normalized excerpts rather than raw byte
  reprs, large encoded blocks or unbounded command output; raw content remains in the artifact;
- the platform creates claim IDs and canonical finding IDs;
- Judge receives the claim, immutable judge identity metadata and each cited
  evidence record plus the same bounded/redacted observed payload the agent saw
  (status, structured fields, headers or stdout/stderr excerpt); evidence summary
  labels alone are insufficient, while platform-only handles are excluded;
- rejected/inconclusive Judge decisions never create a finding;
- aliases and accepted verdict IDs survive display deduplication;
- report output is generated from canonical evidence/findings with provenance;
- product reporting projects professional `zh-CN` and `en-US` Markdown documents from typed blocks
  while retaining the immutable `ReportView.markdown` as an audit snapshot;
- only an official accepted evaluator terminal record may project a verified answer/flag; the
  projection includes its source sequence and SHA-256, while rejected/partial/pending answers stay
  hidden;
- confirmed-finding and run-detail views expose that verified result next to the Judge-confirmed
  finding chain without conflating Judge acceptance with evaluator acceptance;
- `verdict.recorded` is replayed from its stored verdict payload; canonical
  finding identity is never recomputed during resume;
- missing observation/claim/verdict payloads fail replay closed rather than
  silently dropping an accepted finding;
- the ViewModel exposes the complete `evidence -> claim -> verdict -> finding`
  chain from the same event snapshot used by the report;
- terminal events and the completed report carry the same `source_revision`,
  `source_sha256`, `report_sha256` and ordered source-event lineage, including
  duplicate IDs, and any mismatch fails projection;
- evaluator rejection remains separate from Judge acceptance and cannot create
  successful terminal state.

## Exit gate

Phase 4 is `passed` only when automatic normalization, accepted/rejected Judge
paths, finding alias preservation, canonical report provenance, evaluator
separation, bilingual professional report projection, accepted-result visibility,
raw-output containment and the clean-commit release regression pass.
