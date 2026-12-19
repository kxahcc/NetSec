# Repository Architecture

This document is the canonical repository map for NetSec Agent Runtime V3. It
exists so that a feature, harness change, platform service or test has exactly
one obvious home.

## Top-level layout

```text
agent/                       # Agent Runtime V3 core and harness (single V3 core home)
  runtime/                   # kernel, harness, providers, tools, evidence, capabilities
  llm/                       # shared LLM provider abstraction and adapters
  core/                      # shared models/config/redaction utilities
services/                    # platform business and peripheral services
  api/netsec_control_plane/  # Product API, projects, work sessions, config, auth, stores
  runtime-v3-cli/            # headless, competition and portable CLI runner
  knowledge-service/         # knowledge registry, ingestion and retrieval
  skill-service/             # skill index, drafts, lifecycle and learning
  web-intel-agent/           # web/asset intelligence helpers and domain services
packages/contracts/          # cross-process typed contracts
apps/web/                    # React product UI
skills/                      # external skill corpus (capability data, not core code)
knowledge/                   # knowledge import manifests and source data
configs/runtime-v3/          # Runtime V3 production configuration
configs/shared/              # shared operational data still consumed by the control plane
tests/                       # unit, guard, contract, fixture and gate tools
deploy/                      # deployment, packaging and portable bundle assets
docs/                        # V3 design, contracts, deployment and active audit ledger
scripts/                     # product and operator entrypoints (no retired V2 gates)
```

## `agent/` ownership

`agent/runtime/` is the only Runtime V3 core/harness package:

- **Kernel / lifecycle**: `kernel.py`, `action_contract.py`, `termination.py`,
  `outcomes.py`, `event_store.py`, `runtime/` operation state.
- **Harness**: `context.py`, `context_compaction.py`, `memory*.py`,
  `harness_registry.py`, `harness_*_metrics.py`, `prompt_composer.py`,
  `delegation.py`, `agent_instances.py`, `sustained_operation.py`.
- **Tool runtime and capabilities**: `tool_runtime.py`, `capabilities.py`,
  `capability_packs.py`, `capability_pack_support.py`, `model_tools.py` and the
  `*_pack.py` capability packs.
- **Verification / projection**: `evidence.py`, `viewmodel.py`, `reporting.py`,
  `adapters.py`, `approvals.py`.
- **Providers / environments**: `provider.py`, `providers.py`, `model_runtime.py`,
  `ports.py`, `web_session.py`.

`agent/llm/` is the shared provider adapter layer used by both Runtime V3 and
model-configuration APIs. New harness or runtime behavior belongs in
`agent/runtime/`, never in the control-plane service package or in a test.

Legacy V2 runtime modules still present under `agent/core/` and
`agent/integrations/` are compatibility code for the legacy control-plane
bridges; they are not part of the Runtime V3 execution path and must not receive
new V3 features. Retiring those bridges removes the remaining legacy modules.

## `services/` ownership

`services/` contains platform business logic and peripheral services. It may
import `agent.runtime` public contracts, but it must not implement its own
agent loop, context assembly, delegation, settlement or model-action parser.

- `services/api/netsec_control_plane` owns FastAPI product routes, project and
  WorkSession state, authorization, quotas, storage and product read models.
- `services/runtime-v3-cli` owns the headless/competition/portable runner.
- `services/knowledge-service`, `services/skill-service` and
  `services/web-intel-agent` own their domain services and data adapters.

## Change placement rules

1. **Change harness/context/memory/delegation** -> `agent/runtime/`.
2. **Add a tool capability** -> `agent/runtime/` capability pack or the
   appropriate execution adapter, plus a capability test and fixture.
3. **Add a product page/business API** -> `services/api/netsec_control_plane/`
   and `apps/web/`; do not change Kernel/Judge settlement to fit a page.
4. **Add an execution environment** -> environment adapter/provider in
   `agent/runtime/providers.py` + profile data in `configs/runtime-v3/`.
5. **Add external skills/knowledge** -> `skills/` or `knowledge/` and the
   corresponding service adapter; never vendor them into Agent code.
6. **Add tests/gates** -> `tests/` and `tests/fixtures/runtime-v3/`; test-only
   manifests and baselines never live in `configs/` or product docs.

## Dependency direction

```text
apps/web -> services/api/netsec_control_plane -> packages/contracts
services/* -> packages/contracts + agent.runtime public API
agent/runtime -> packages/contracts + agent.runtime internals
```

`agent/runtime` must not import FastAPI, control-plane stores, web routes or
frontend code. Contracts are shared downward; business services depend on the
Agent public API, never the reverse.
