# Platform Control Plane

This directory contains the product control plane API (`netsec_control_plane`)
and the legacy V2 compatibility package (`netsec_agent_framework`) while its
remaining bridges are retired.

- `netsec_control_plane/`: FastAPI product API, Projects, WorkSessions,
  Runtime V3 run launch/projection, settings, auth, quotas, storage and report
  read models.
- `netsec_agent_framework/`: legacy V2 orchestration compatibility code only;
  new Runtime V3 code must not import it.

The control plane calls the Runtime V3 public API from `agent/`; it must not
implement its own agent loop, context assembly, delegation, settlement or
model command parser.

Repository rules: [docs/design/repository-architecture.md](../../docs/design/repository-architecture.md).
