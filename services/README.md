# Platform Services

`services/` contains platform business logic and peripheral services. It may
consume the `agent.runtime` public facade, but it must not reimplement the
agent loop, Harness, delegation, settlement or model command parsing.

- `control_plane/netsec_control_plane/` — FastAPI product API, Projects,
  WorkSessions, authorization, quotas, storage, settings and product reads.
- `execution/netsec_execution_service/` — execution-environment profiles and
  local/container/SSH/browser adapter selection.
- `cli/netsec_runtime_v3_cli/` — headless, competition and portable Runtime V3 CLI.
- `knowledge/netsec_knowledge_service/` — knowledge registry, ingestion and retrieval.
- `skills/netsec_skill_service/` — external Skill catalog indexing and resource loading.

Web/asset parsing used by target observations belongs to capability handlers in
`agent/tools/`; no empty placeholder service is kept here.

Canonical repository rules: [docs/design/repository-architecture.md](../docs/design/repository-architecture.md).
