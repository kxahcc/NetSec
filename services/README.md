# Platform Services

`services/` contains product business logic and peripheral services. It must
call `agent.runtime` rather than reimplementing the agent loop, Harness,
delegation, settlement or model command parsing.

- `api/netsec_control_plane/` — product API, Projects/WorkSessions, authorization,
  quotas, storage, settings and read models.
- `runtime-v3-cli/` — headless/competition/portable Runtime V3 CLI.
- `knowledge-service/` — knowledge registry, ingestion and retrieval.
- `skill-service/` — skill index, lifecycle and learning.
- `web-intel-agent/` — web/asset intelligence helpers.
- `agent-framework/` — legacy V2 compatibility package still imported by the
  legacy control-plane bridges; it is not part of Runtime V3 core and retires
  with those bridges.

Canonical repository rules: [docs/design/repository-architecture.md](../docs/design/repository-architecture.md).
