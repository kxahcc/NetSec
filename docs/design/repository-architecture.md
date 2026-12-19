# Repository Architecture

This is the canonical repository map for NetSec Agent Runtime V3. It exists so
that every feature, harness change, capability, platform service and test has
one obvious home.

## Top-level layout

```text
agent/                       # Agent Runtime V3 core and harness
  kernel/                    # model loop, action contract, lifecycle, settlement, outcomes
  harness/                   # context, compaction, memory, prompts, delegation, disclosure, metrics
  runtime/                   # event store, state, operations, approvals, scope, adapters, web sessions
  providers/                 # LLM/provider abstraction and execution runner contracts
  tools/                     # tool runtime, capability registry and capability packs
  verification/              # evidence, viewmodel and reporting projections
services/                    # platform business and peripheral services
  control_plane/             # FastAPI product API, projects, WorkSessions, settings, auth, stores
  knowledge/                 # knowledge registry, ingestion and retrieval
  skills/                    # skill index, drafts, lifecycle and learning
  web_intel/                 # web/asset intelligence helpers and domain services
  cli/                       # headless, competition and portable Runtime V3 CLI
packages/contracts/          # cross-process typed contracts
apps/web/                    # React product UI
skills/                      # external skill corpus (capability data, not core code)
knowledge/                   # knowledge import manifests and source data
configs/runtime-v3/          # Runtime V3 production configuration
configs/shared/              # genuinely shared operational configuration
tests/unit/                  # unit and contract tests
tests/guard/                 # structural and anti-regression guards
tests/gates/                 # fast/R1/metrics/release/holdout gate tools
tests/fixtures/runtime-v3/   # gate manifests and acceptance baselines
deploy/                      # deployment, packaging and portable bundle assets
docs/                        # V3 design, contracts, deployment and active audit ledger
scripts/                     # product/operator entrypoints and tooling (no gate tools)
```

## `agent/` ownership

`agent/runtime/__init__.py` is the stable public facade for V3 callers. The
implementation is split by responsibility so “where do I change the harness?”
has a direct answer:

- **Kernel**: `agent/kernel/` — `kernel.py`, `action_contract.py`,
  `termination.py`, `outcomes.py`, `execution_limits.py`, `live_context.py`.
- **Harness**: `agent/harness/` — `context.py`, `context_compaction.py`,
  `memory*.py`, `harness_registry.py`, `harness_*_metrics.py`,
  `prompt_composer.py`, `delegation.py`, `agent_instances.py`, `domain_agents.py`.
- **Runtime state and coordination**: `agent/runtime/` — `event_store.py`,
  `artifacts.py`, `approvals.py`, `scope.py`, `session_scope.py`,
  `operation_*.py`, `sustained_operation.py`, `adapters.py`, `web_session.py`.
- **Providers**: `agent/providers/` — LLM `provider.py`, `providers.py`,
  `model_runtime.py`, `ports.py`.
- **Tools and capabilities**: `agent/tools/` — `tool_runtime.py`,
  `capabilities.py`, `capability_packs.py`, `capability_pack_support.py`,
  `domain_packs.py`, `base_tools.py`, `model_tools.py` and all `*_pack.py`
  security capability packs.
- **Verification projections**: `agent/verification/` — `evidence.py`,
  `evidence_*.py`, `viewmodel.py`, `reporting.py`.

`agent/llm/` remains the shared provider adapter layer used by model
configuration. Legacy V2 modules under `agent/core/`, `agent/integrations/`,
`agent/storage/` and `agent/reports/` are compatibility-only inputs for the
remaining legacy control-plane bridges; new Runtime V3 behavior must never be
added there.

## `services/` ownership

`services/` contains platform business logic and peripheral services. It may
import `agent.runtime` public contracts, but it must not implement its own
agent loop, context assembly, delegation, settlement or model-action parser.

- `services/control_plane/netsec_control_plane` owns FastAPI product routes,
  project and WorkSession state, authorization, quotas, storage, settings and
  product read models.
- `services/control_plane/netsec_agent_framework` is legacy V2 compatibility
  code retained only while remaining control-plane bridges are retired.
- `services/cli` owns headless/competition/portable Runtime V3 execution.
- `services/knowledge`, `services/skills` and `services/web_intel` own their
  domain services and data adapters.

## Change placement rules

1. **Change the loop, action contract, termination or settlement** ->
   `agent/kernel/`.
2. **Change context, memory, compaction, prompts, delegation or metrics** ->
   `agent/harness/`.
3. **Change event/state, recovery, approvals, scope or operation coordination**
   -> `agent/runtime/`.
4. **Add an LLM/environment provider** -> `agent/providers/`.
5. **Add a tool capability or security pack** -> `agent/tools/`, with its
   contract test and fixture.
6. **Change evidence, verdict, report or ViewModel projection** ->
   `agent/verification/`.
7. **Change projects, WorkSessions, authorization, settings or product APIs**
   -> `services/control_plane/netsec_control_plane/` and `apps/web/`; do not
   change Kernel/Judge settlement to fit a page.
8. **Add external skills or knowledge** -> `skills/` or `knowledge/` and the
   corresponding service adapter; never vendor them into Agent core code.
9. **Add tests or gates** -> `tests/unit`, `tests/guard`, `tests/gates` and
   `tests/fixtures/runtime-v3/`; test baselines never live in `configs/` or
   product docs.

## Dependency direction

```text
apps/web -> services/control_plane -> packages/contracts
services/* -> packages/contracts + agent.runtime public API
agent/runtime facade -> agent/{kernel,harness,runtime,providers,tools,verification}
```

`agent/` must not import FastAPI, control-plane stores, web routes or frontend
code. Contracts are shared downward; business services depend on the Agent
public API, never the reverse.
