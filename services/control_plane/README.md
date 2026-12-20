# Platform Control Plane

This directory contains the Runtime V3 product control plane API
(`netsec_control_plane`).

- `netsec_control_plane/`: FastAPI product API, Projects, WorkSessions,
  Runtime V3 run launch/projection, settings, auth, quotas, storage and report
  read models.

The control plane calls the Runtime V3 public API from `agent/` and the
execution-environment boundary from `services/execution`; it must not implement
its own agent loop, context assembly, delegation, settlement, model command
parser or environment adapter selection.

Repository rules: [docs/design/repository-architecture.md](../../docs/design/repository-architecture.md).
