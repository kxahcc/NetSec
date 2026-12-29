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
- human-facing observation/evidence summaries are projected into normalized user text rather than
  raw byte reprs, code lines, large encoded blocks or unbounded command output; execution-output
  observations become a localized execution outcome with an artifact pointer or an explicit
  raw-output-omitted note; platform entity IDs, UUIDs, long hashes, absolute workspace paths and
  redaction sentinels are removed from primary UI text while raw content remains in the artifact
  download and technical export;
- the platform creates claim IDs and canonical finding IDs;
- Judge receives the claim, immutable judge identity metadata and each cited
  evidence record plus the same bounded/redacted observed payload the agent saw
  (status, structured fields, headers or stdout/stderr excerpt); evidence summary
  labels alone are insufficient, while platform-only handles are excluded;
- rejected/inconclusive Judge decisions never create a finding;
- aliases and accepted verdict IDs survive display deduplication;
- report output is generated from canonical evidence/findings with provenance;
- before `submit_solution` or `finish` for a substantive task, the Agent writes user-facing
  `reports/<slug>.zh-CN.md` and `reports/<slug>.en-US.md` deliverables with equivalent content;
  the domain profile follows the task (CTF write-up, vulnerability assessment with
  analysis/PoC/risk/remediation, reverse/forensic analysis, recon/OSINT, or general analysis);
- the Kernel blocks `submit_solution` and `finish` with a `completion_blocked` observation while
  either required report is missing, empty or oversized; it does not call the evaluator or enter
  terminal state until both bounded reports exist;
- user-facing reports contain no platform entity IDs, report/evidence hashes, workspace absolute
  paths, raw stdout/bytes, runner terms or internal enum values; these remain available only in the
  typed JSON/technical export and audit projections;
- product reporting validates and sanitizes workspace deliverables, preserves Markdown, fenced
  code, tables and KaTeX math, then combines them with canonical verified-result, validation and
  limitation facts; missing risk ratings or remediation are stated as not recorded, never invented;
- the immutable `ReportView.markdown` remains an audit snapshot only and is not rendered as the
  user-facing report in Web/CLI product views;
- only an official accepted evaluator terminal record may project a verified answer/flag; the
  typed projection and technical JSON export retain source sequence and SHA-256 for audit, while
  user-facing report surfaces show the accepted value and validation state; rejected/partial/
  pending answers stay hidden;
- confirmed-finding and run-detail views expose that verified result prominently next to the
  Judge-confirmed finding chain without conflating Judge acceptance with evaluator acceptance;
  technical IDs, internal sequences and hashes remain only in typed projection/JSON export and are
  not rendered in the primary UI;
- Finding, Claim and Verdict analysis text is rendered as Markdown with KaTeX support in proof
  chains and finding drawers; it must not be flattened into a plain-text excerpt. Agent guidance
  requires concise Markdown and `$...$` equations for these analysis fields. Duplicate claims that
  repeat the Finding narrative are summarized by count rather than rendered as duplicate cards;
- hidden values in user-facing prose are omitted rather than rendered as placeholder stars,
  brackets or parenthetical redaction labels; accepted values remain on the separate verified
  result surface. Long analysis summaries collapse behind an explicit user-controlled expand
  action and must not introduce nested scroll containers;
- artifact download surfaces provide a rendered preview before download (Markdown/KaTeX, JSON,
  text/code, image, PDF), with explicit binary/oversize fallbacks and no raw HTML injection;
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
separation, domain-profiled bilingual user deliverables, internal-identifier
containment, Markdown/math rendering, accepted-result visibility, raw-output
containment and the clean-commit release regression pass.
