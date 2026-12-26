# Execution Environment Service

`netsec_execution_service` is the single boundary between declarative Runtime V3
environment profiles and concrete execution adapters.

- `profiles.py` loads `configs/runtime-v3/environment-profiles.yaml`, validates
  environments and resolves one Run's default or requested profile.
- `environment_profile_store.py` persists operator overlays and readback for the
  CLI and control plane without making the execution layer depend on FastAPI.
- `environment_readiness.py` owns the shared process, browser, remote-worker
  and capability-preflight readiness projection used by both product surfaces.
- `adapters.py` selects local, container, SSH and browser adapters from the
  resolved `ExecutionEnvironmentSpec`; it never chooses an unrequested Host
  fallback when an isolated adapter is unavailable.

The control plane and CLI consume this service. `agent/` does not import it,
which keeps the dependency direction `services -> agent public contracts`.

Repository rules: [docs/design/repository-architecture.md](../../docs/design/repository-architecture.md).
