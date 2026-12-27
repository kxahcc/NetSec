# Current Audit Documents

This directory contains the maintained Runtime V3 audit trail:

- `runtime-v3-closure-ledger.md`: the current phase closure ledger and gate
  pointers;
- `v3.0.0-release-baseline-audit.md`: immutable `v3.0.0` release anchor,
  clean-gate, GitHub Actions, Kali and known-boundary evidence;
- `v3.1-productization-baseline-audit.md`: Diátaxis documentation migration,
  V3.1.0 version alignment, real wheel/portable builds and clean gates;
- `v3-final-stabilization-audit.md`: final V3 stabilization closure for release
  governance, project memory, remote workspace sync, onboarding, strict unseen
  holdout, Kali storage/tool governance and single-admin authentication;
- `ci-storage-budget-extension-audit.md`: clean-checkout CI temp-dir repair,
  same-Run operator budget continuation, onboarding and UI-density pagination,
  Kali dangling-image/PostgreSQL retention cleanup and final clean gates;
- `r4-baseline-gap-audit-2026-12-20.md`: R4 基线逐项对账、前序插入阶段复核与
  V4.1–V4.7 缺口清单；
- `tool-credential-truth-and-settings-flow-audit.md`: 工具级 MCP 凭据真值、设置页操作流、
  审计口径同步与环境清理收口证据；
- `adapterless-environment-cli-onboarding-audit.md`: 环境 PATH 发现、positional 参数、
  受管只读 argv、无代码外部 CLI 声明与前端口径收口证据；
- `g51a-golden-trace-audit.md` and `g51b-domain-holdout-audit.md`: R5 G5.1A/B
  offline golden-trace and domain/Agent-path closure evidence;
- `g52a-security-boundary-audit.md`: R5 G5.2A six-group security, isolation,
  secret, material and resource-boundary closure evidence;
- `g52b-concurrency-staging-audit.md`: R5 G5.2B concurrency, target lock,
  lease/fencing, cleanup proof, provider lifecycle and cross-VM staging
  closure evidence;
- `g53a-performance-cache-context-cost-audit.md`: R5 G5.3A measured offline
  performance, cache, context watermark/compaction target, tool latency and
  cost baseline, missing-telemetry semantics and regression-gate evidence;
- `g53b-sustained-pressure-slo-ratchet-audit.md`: R5 G5.3B sustained-operation,
  multi-project/multi-session admission pressure, cancellation isolation,
  restart takeover, long-history recovery and retention SLO-ratchet evidence;
- `r5-g51-g52-recheck-2026-12-22.md`: independent pre-G5.3 re-audit of
  G5.1A/G5.1B/G5.2A/G5.2B, including ToolRuntime path, manifest enforcement,
  cross-IP-version scope, secret rotation and material-seed resume fixes;
- `product-blueprint-audit-2026-12-18.md` and `r0-design-audit-2026-12-18.md`:
  the R0 product/design audits.

Standalone V2 audit ledgers, pre-run checklists and historical failure logs were
moved to the git-ignored `ref/docs-archive/v2/audit/` archive. Old branches
preserve their history; V3 Git does not.
