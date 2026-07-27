# NetSec Agent

NetSec Agent V2 is a first-party ASM + Pentest Agent platform for authorized local security research. The product flow is:

```text
Domain / CIDR / ASN
  -> Web Asset Intelligence Agent
  -> user-approved scope, assets, and quotas
  -> Web/API attack-surface assessment
  -> selected target handoff
  -> Host Pentest Agent
  -> evidence, recovery, report, and Skill distillation
```

## Repository map

| Path | Role | Git policy |
| --- | --- | --- |
| `agent/` | Shared runtime primitives, native tool adapters, policy, context, LLM provider integration, evidence storage, and reporting utilities used by V2 Agent workers. | Tracked source |
| `apps/web/` | NetSec Operator Console / Web UI. | Tracked source; build output ignored |
| `services/api/` | Control Plane API for engagements, assets, approvals, readiness, reports, Knowledge, Skills, and Host runs. | Tracked source |
| `services/agent-framework/` | LangGraph/LangChain adapter layer for V2 global state, multi-agent graph orchestration, Prompt/Tool/Retriever/Runnable glue, HITL, checkpoint/resume/fork, and Host-stage execution. | Tracked source |
| `services/web-intel-agent/` | Web Asset Intelligence Agent implementation: passive discovery, normalization, boundary analysis, Web surface, safe validation. | Tracked source |
| `services/api/netsec_control_plane/agent_worker_runner.py` | Unified Agent Worker loop for Stage 1 and Host Pentest missions: LLM tool loop, native tools, optional external MCP clients, Observation envelopes, and Human Gate resume. | Tracked source |
| `services/knowledge-service/` | Knowledge Gateway, catalog, retrieval, embedding, and SQL/pgvector storage abstractions. | Tracked source |
| `services/skill-service/` | Skill registry, recommendation, distillation draft checks, and approval/publishing flow. | Tracked source |
| `packages/contracts/` | Versioned schemas shared by Web Agent, Control Plane, Agent Worker, Knowledge, Skill, Evidence, and UI. | Tracked source |
| `configs/` | Read-only product defaults and the reviewed native Tool Registry. Web-managed runtime settings are stored under ignored `runtime/config/`; secrets are stored under ignored `runtime/secrets/`. | Defaults and registry tracked; runtime values and secrets not tracked |
| `deploy/` | Deployment material, migrations, compose/local launcher plans, and `deploy/scripts/` for host/Kali bootstrap helpers. | Tracked source only |
| `knowledge/` | Reviewed built-in seed knowledge that is safe to ship. Runtime imports, embeddings, and web pages live in DB/runtime storage. | Approved seed material tracked |
| `skills/` | Built-in approved Skills. Runtime drafts and generated Skills stay under ignored runtime storage until reviewed. | Approved Skills tracked |
| `tests/` | Unit tests and sanitized fixtures. Tests may generate temporary target manifests at runtime; fixed lab inventories are not tracked. | Tracked source and sanitized fixtures |
| `docs/v2/` | V2 SDD, implementation ledger, status, ADRs, contracts, threat model, and acceptance matrix. | Tracked source of truth |
| `runtime/` | Generated runtime state, knowledge cache, approved runtime Skills, DB scratch files, evidence staging. | Ignored |
| `artifacts/` | Run outputs, reports, evidence artifacts, bundles, debug material. | Ignored |
| `ref/` | External references and intermediate development material. | Ignored |

Top-level `lab/` and `scripts/` are intentionally not product roots. Fixed target inventories must be passed through local runtime configuration, Web-approved scope, or Knowledge/Evidence records, and must not be tracked as repository files.

The product starts from `configs/runtime.defaults.yaml` and `configs/tool-registry.yaml`. Web settings persist actual database, embedding, model, and MCP configuration under ignored `runtime/` paths, so normal Kali deployment does not require copying templates or exporting a large environment file. An ignored `configs/runtime.local.yaml` is only needed for an advanced bootstrap override.

## Primary docs

- `docs/v2/NetSec Agent V2系统需求与设计.md` — V2 source-of-truth SDD.
- `docs/v2/实施计划.md` — implementation ledger and progress tracker.
- `docs/v2/实现状态.md` — current implementation dashboard.
- `docs/v2/文档地图与维护约定.md` — how the docs are divided.
- `.agents/agent.md` — AI contributor entrypoint for this repository.
