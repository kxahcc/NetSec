# Current Design Documents

This directory contains maintained design documents. The authoritative design is
`runtime-v3-authoritative-design.md`; it remains authoritative when wording differs.

- `runtime-v3-architecture.md`: Runtime V3 implementation invariants.
- `benchmark-adapter-boundary.md`: declarative benchmark and evaluator boundary.
- `steady-state-task-onboarding-design.md`: reusable adapter profiles, inert
  task manifests, operator overlay reload, project-bound preflight, frozen
  evaluator recovery and the bilingual professional-task onboarding flow.
- `operator-environment-and-external-tool-registry-design.md`: operator
  execution-environment overlay, SSH competition VMs, declarative external CLI
  capability packs, tool inventory projection and environment-specific probes.
- `remote-kali-workspace-sync-design.md`: continuous incremental remote-to-local
  workspace mirroring, checksum/readback/conflict boundaries and Run lifecycle.
- `first-run-single-page-onboarding-design.md`: fresh-install readiness projection,
  model/environment/boundary guidance, durable skip/complete and project handoff.
- `runtime-v3-operator-budget-extension-design.md`: atomic same-Run budget
  extension after exhaustion, preserved usage counters, operator audit and the
  bilingual Run-panel top-up interaction.
- `v3.1-productization-design.md`: V3.0.0 stable baseline, V3.1 compatibility
  scope, Diátaxis documentation architecture, root product governance and
  reproducible distribution-build acceptance.
- `product-blueprint.md`: overall product entity, page, navigation, resource
  layering and capability-result collection blueprint. It is the maintained
  product/UI baseline under the authoritative design; module-level detailed designs follow
  its BP-M1 through BP-M12 sequence.
- `agent-harness-blueprint.md`: R0 Harness design for Preset × Role,
  AgentInstance/Run ownership, resident base tools, progressive capability
  disclosure, context/cache, layered memory, prompt/description registry,
  multi-agent delegation and competition/headless orchestration.
- `r0-design-decisions.md`: closed R0 operator decisions (D-01 through D-10)
  and their final terminology, including `live`, `sustained` and Sustained
  Operation.
- `r0-implementation-roadmap.md`: frozen R0-to-R5 implementation roadmap,
  task IDs, dependencies, exit gates and operator-visible verification ledger.
- `r2-product-data-foundation-design.md`: R2 detail design for project identity
  and immutable snapshots, WorkSession persistence, ProjectResourcePolicy,
  rebuildable project read models, capability result normalization and the
  product API surface without a second execution truth.
- `h-m1-configuration-registry-design.md`: H1.1–H1.3 detail design for
  Preset/Role/TargetContext/ContinuityMode schemas, 19-Role migration and
  coverage, deterministic Prompt/Description composition and cache hashes.
- `h-m2-agent-instance-delegation-design.md`: H2.1–H2.3 detail design for
  AgentInstance resolution, delegation contracts, provenance, concurrency,
  cleanup and durable recovery boundaries.
- `h-m3-sustained-operation-design.md`: H2.3 detail design for the durable
  Sustained Operation coordinator, bounded Run chain, waiting/resume policy,
  operation-level lease fencing and restart/takeover acceptance matrix.
- `h-m3-base-tools-and-authorization-design.md`: H3.1 design for resident base
  capabilities, environment/provider preflight, stable model tool schema and
  standard/open authorization semantics without bypassing hard boundaries.
- `h-m3-progressive-disclosure-design.md`: H3.2 design for explicit capability
  search/activation/deactivation, durable Skill discovery and sticky dynamic
  methodology projection that preserves prompt-cache prefixes.
- `h-m4-context-compaction-design.md`: H4.1 design for per-AgentInstance stable
  context prefixes, append-only history, bounded dynamic tails, artifact and
  evidence pointers, high-watermark checkpoint compaction, fail-closed recovery
  and provider-native cache replay.
- `h-m4-memory-isolation-design.md`: H4.2 design for four memory layers,
  candidate/confirmed trust, evidence-bound promotion, competition and project
  isolation, expiry/delete/audit and safe context projection.
- `h-m5-competition-headless-design.md`: H5.1 design for competition execution
  selection, multi-Role delegation, official evaluator feedback, resumable
  paused sessions, persistent deadlines and the bounded result bundle.
- `h-m5-live-context-sustained-design.md`: H5.2 design for frozen live-context
  RoE policy, mutation/raw approval, baseline/cleanup enforcement, model-visible
  policy projection and live `single_run`/`sustained` composition.
- `h-m6-harness-metrics-design.md`: H6.1 design for canonical Run-event cache,
  context, active-tool, delegation-quality, memory-isolation and recovery
  metrics, including fail-closed `not_measured` semantics and threshold gates.
- `h-m6-r1-golden-fault-gate.md`: H6.2 offline R1 gate manifest, golden/fault
  node coverage, fast-gate selection and clean-commit T3 closure contract.
- `capability-result-test-matrix.md`: R0 capability/result/pages/test matrix
  connecting domain providers, structured results and verification layers.
- `frontend-experience-blueprint.md`: R0 frontend layout, interaction, Agent
  Tree/context/decision-summary, result pages, responsive/localization and
  browser acceptance blueprint.
- `r3.6-web-intel-and-knowledge-retrieval.md`: R3.6 service boundary for
  domain-intelligence parsing plus default local BM25, optional hybrid retrieval,
  graph expansion and Knowledge settings/API behavior.
- `repository-architecture.md`: canonical repository layout, module ownership
  and dependency direction for Runtime V3.
- `capability-pack-sdk.md`: external Capability Pack entry-point contract,
  provider context, failure semantics and extension rules.
- `v4.6-wave-a-capability-design.md`: V4.6 Wave A capability design for
  Recon/OSINT, Web/API transports, Cryptography, Host/AD protocols and
  CTF/Benchmark adapter/result coverage.
- `r4.0-model-and-project-input-foundation.md`: R4.0–R4.2 model gateway,
  cache-aware context accounting, project material/Git workspace and product
  UI foundation.
- `r5.0-final-maturation-and-release-design.md`: R5.0 final DoD, G5
  sub-stage decomposition, final domain/display blueprint, T5 live policy,
  VM resource limits and workstation/Kali temp-artifact cleanup rules.
- `g51a-cross-domain-golden-trace-design.md`: G5.1A offline cross-domain
  golden trace and fault-injection design for Web/Recon/OSINT, competition,
  live cleanup/readback and sustained/cancel/recovery oracle reuse.
- `g51b-domain-holdout-and-agent-path-design.md`: G5.1B fourteen-domain
  holdout, nineteen-Role Agent path, registry-count truth, output normalizer
  coverage and workspace-scope boundary design.
- `g52a-security-isolation-and-resource-boundary-design.md`: G5.2A six-group
  security/isolation gate covering scope/RoE, approvals, memory, secrets,
  artifacts/materials and resource-policy fail-closed boundaries.
- `g52b-concurrency-lease-cleanup-and-staging-boundary-design.md`: G5.2B
  concurrency, per-target read/write arbitration, durable lease/fencing,
  provider lifecycle sanitization, cleanup-proof recovery and cross-VM
  staging boundaries.
- `g53a-performance-cache-context-cost-baseline-design.md`: G5.3A canonical
  performance/cache/context-watermark/compaction-target/tool-latency/cost
  measurement baseline, missing-telemetry semantics and regression gate.
- `g53b-sustained-pressure-and-slo-ratchet-design.md`: G5.3B sustained background
  continuation admission, multi-project/multi-session pressure, restart
  takeover, long-history recovery/retention and SLO ratchet design.
- `r5-local-live-validation-campaign-design.md`: G5.4A local Flash live
  campaign lanes, hard budget/time bounds and failure-exit rules.
- `r5-local-benchmark-sustained-pilot-design.md`: local controlled evaluator
  benchmark plus cross-process sustained-operation restart pilot.
- `r5-agent-harness-benchmark-remediation-design.md`: benchmark-driven target
  binding, workspace lifecycle, capability input diagnostics, progress guidance,
  isolated ephemeral targets, budgeted model/Judge/Verifier calls and the
  Phase C Cybench closure boundary.
All V2 narrative design documents (including the old V2 terminal-state
contract) are archived under `ref/docs-archive/v2/` and are not tracked.
