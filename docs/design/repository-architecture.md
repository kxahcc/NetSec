# Repository Architecture

状态：**当前有效设计**。实现状态、提交与验收证据只记录在路线图和审计账本。

This is the canonical repository map for NetSec Agent Runtime V3. Every
feature, Harness change, capability, platform service and test has one obvious
home. The repository contains V3 production code only; V2 workflows, configs
and historical evidence remain in Git history on their retired branch.

## Top-level layout

```text
agent/                       # the only Agent Runtime V3 core and Harness
  kernel/                    # model loop, action contract, lifecycle, termination, settlement
  harness/                   # context, prompts, memory, compaction, delegation, disclosure, metrics
  runtime/                   # events, checkpoints, recovery, approvals, scope, coordination, ToolRuntime and capability registry
  providers/                 # model/tool provider abstractions, LiteLLM catalog/reasoning/token accounting and low-level adapters
  tools/                     # declarative capability-pack registry, built-in packs and provider handlers
  verification/              # evidence, Judge/verifier ports, ViewModel and report projections

services/                    # platform business logic and peripheral services
  control_plane/             # FastAPI product API, Projects, WorkSessions, auth, settings, storage, read models
  execution/                 # environment profiles and local/container/SSH/browser adapter selection
  knowledge/                 # knowledge registry, ingestion, retrieval and graph/search backends
  skills/                    # external Skill catalog indexing, loading and availability
  web_intel/                 # domain-intelligence parsing and Recon/Web/OSINT result normalization
  cli/                       # headless, competition and portable Runtime V3 CLI

packages/contracts/          # cross-process typed contracts (Runtime V3 only)
packages/runtime-core/       # independent core distribution project (contracts + kernel/harness/runtime/verification)
packages/capabilities/       # independent agent.tools capability-pack distribution
packages/execution/          # execution profiles/adapters distribution
packages/web-intel/          # domain-intelligence service distribution
packages/skills/             # Skill catalog service distribution
packages/knowledge/          # Knowledge service distribution
packages/control-plane/      # FastAPI/product control-plane distribution
packages/cli/                # headless/competition/portable CLI distribution
apps/web/                    # React operator console over product APIs and Run ViewModels
skills/                      # external V3 Skill corpus and vendor integrations
knowledge/                   # V3 knowledge source manifests and data
configs/runtime-v3/          # Runtime V3 product defaults, presets, roles, profiles and adapters
configs/shared/              # reviewed operational data with a live V3 consumer
docs/                        # product/user docs, current design, contracts, decisions and audit records
tests/unit/                  # unit and contract tests
tests/guard/                 # structural and anti-regression guards
tests/gates/                 # fast, R1, metrics and regression gate tools
tests/tools/                 # operator-side acceptance collectors and external evaluation oracles
tests/fixtures/runtime-v3/   # gate manifests, baselines and machine-consumed acceptance artifacts
deploy/                      # deployment, packaging and portable bundle assets
scripts/                     # product/operator entrypoints; not a test-gate dumping ground
```

## `agent/` ownership

`agent/runtime/__init__.py` is the stable public facade for Runtime V3 callers.
The implementation is split so "where do I change the Harness?" has one answer:

- **Kernel**: `agent/kernel/` - `kernel.py`, `action_contract.py`,
  `termination.py`, `outcomes.py`, `execution_limits.py`, `live_context.py`,
  and `official_evaluator_results.py` (official receipt projection/Finding recording).
- **Harness**: `agent/harness/` - context and compaction, prompts, memory,
  delegation, agent instances, domain roles, evaluator feedback projection,
  harness registry and metrics.
- **Runtime state and coordination**: `agent/runtime/` - event store, artifacts,
  approvals, scope, session scope, operations, recovery, adapters, web sessions,
  `ToolRuntime`, the environment-aware `CapabilityRegistry` and provider contracts.
- **Providers**: `agent/providers/` - model provider ports/implementations and
  low-level process, HTTP, browser and MCP provider adapters. `llm/catalog.py`,
  `llm/reasoning.py` and `llm/token_count.py` own model metadata, normalized
  reasoning effort and token accounting; `model_tools.py` owns provider-native
  tool schemas and model action coercion; LiteLLM is the canonical transport.
- **Capability packs**: `agent/tools/` - declarative pack registry, built-in
  security-domain handlers and provider adapters. Packs depend on runtime public
  contracts; the core runtime never imports `agent.tools`.
- **Verification**: `agent/verification/` - evidence bindings, verifier/Judge
  projections, canonical ViewModel and reporting projection.

The Agent core owns exploration strategy, mechanism selection, tool choice and
natural-language claims. It does not own platform scope, approvals, evidence
identity, terminal authority, Judge authority or report provenance.

## `services/` ownership

`services/` contains platform business logic and environment integration. It may
consume `agent.runtime` public APIs and `packages/contracts`, but it must not
implement its own agent loop, context assembly, delegation, settlement or model
command parser.

- `services/control_plane/netsec_control_plane/` owns FastAPI product routes,
  Project and WorkSession persistence, authorization, quotas, global settings,
  resource-catalog policy and rebuildable product read models. Project input
  materials use the product schema/store plus bounded archive and Git import
  services; model configuration is split into provider types, routing, catalog,
  role profiles and local persistence modules with a stable `model_config.py`
  facade.
- `services/execution/netsec_execution_service/` owns declarative environment
  profile resolution, operator overlay persistence, readiness projection and
  selection of local, container, SSH and browser adapters for one Run. A
  requested isolated adapter never falls back to an unrequested Host runner.
- `services/knowledge/netsec_knowledge_service/` owns Knowledge ingestion,
  retrieval, citations and graph/search projections.
- `services/skills/netsec_skill_service/` owns indexing and loading the external
  corpus under `skills/`; the corpus itself remains independent and extensible.
- `services/web_intel/netsec_web_intel_service/` owns canonical domain/URL/host/ASN
  parsing and Recon, Web/API and OSINT capability-result normalization. It is a
  pure typed service: no FastAPI, control-plane store, Agent loop or fixed
  workflow dependency.
- `services/cli/netsec_runtime_v3_cli/` owns clean-checkout onboarding
  (`init`, `doctor`, `env`), control-plane/worker launch composition and the
  headless/competition/portable CLI over the same Agent core. Control-plane
  imports stay lazy so the portable distribution does not acquire FastAPI,
  SQLAlchemy, Knowledge or browser dependencies.

External MCP connectors are global installed resources managed by the control
plane; the execution service owns the `remote_mcp` environment-profile boundary
and provider availability. CLI and HTTP routes share the same MCP read-only
probe/catalog operation, while the Agent capability runtime consumes the stored
tool schemas without introducing a second workflow engine.

## Change placement rules

1. **Loop, action contract, termination or settlement** -> `agent/kernel/`.
2. **Context, memory, compaction, prompts, delegation or disclosure** -> `agent/harness/`.
3. **Events, recovery, approvals, scope or operation coordination** -> `agent/runtime/`.
4. **Model provider or low-level execution provider** -> `agent/providers/`.
5. **ToolRuntime, Capability Registry or environment preflight** -> `agent/runtime/`;
   **capability or security-domain pack** -> `agent/tools/` with its contract test.
6. **Evidence, verdict, report or ViewModel projection** -> `agent/verification/`.
7. **Project, WorkSession, authorization, settings or product API** ->
   `services/control_plane/netsec_control_plane/` and `apps/web/`; never special-case
   Kernel or settlement for a page.
8. **Execution environment profile or runner selection** ->
   `configs/runtime-v3/environment-profiles.yaml` and
   `services/execution/netsec_execution_service/`; never add an environment branch
   to Kernel.
9. **Domain/URL/host parsing or Recon/Web/OSINT result normalization** ->
   `services/web_intel/netsec_web_intel_service/`; cross-service result types
   stay in `packages/contracts/`, never in product stores or Agent core.
10. **External Skill or knowledge source** -> `skills/` or `knowledge/` and the
   corresponding service adapter; never vendor corpus files into Agent core code.
11. **Model gateway, provider catalog, reasoning effort or token accounting** ->
    `agent/providers/llm/` and the control-plane model-config modules; LiteLLM
    remains the canonical provider transport and direct clients are explicit
    fallbacks.
12. **Project files, binaries, source archives or Git repository inputs** ->
    `services/control_plane` project-material store/service plus the execution
    workspace staging boundary. Git operations exposed to the model remain
    ordinary `agent/tools` capabilities in `exec-whitebox`, never a workflow.
13. **Tests, gates or acceptance tooling** -> `tests/unit`, `tests/guard`,
    `tests/gates`, `tests/tools` and `tests/fixtures/runtime-v3/`; gate manifests,
    baselines and machine-consumed acceptance artifacts never live in `configs/`,
    `docs/` or product directories.

## Dependency direction and ownership boundaries

```text
apps/web -> services/control_plane -> packages/contracts
services/control_plane -> services/execution -> agent public contracts
services/control_plane -> services/{knowledge,skills,web_intel}
services/cli -> agent public contracts + packages/contracts
agent/runtime facade -> agent/{kernel,harness,runtime,providers,tools,verification}
```

`agent/` must not import FastAPI, control-plane stores, service modules, web
routes or frontend code. Contracts flow downward. Platform services depend on
the Agent public API, never the reverse.

The repository is one maintenance tree with independent distribution units.
The root `pyproject.toml` is the development/all-in-one compatibility package;
release builds use the eight projects under `packages/`. `runtime-core` owns
only `agent/{kernel,harness,runtime,providers,verification}` plus
`netsec_runtime_v3_contracts` and keeps dependencies to Pydantic and PyYAML.
Its `agent.runtime` includes the standard ToolRuntime and environment-aware
Capability Registry without concrete domain packs. `agent.tools` belongs to
the separate capabilities unit. Control-plane, CLI,
Knowledge, execution and intelligence services declare downward dependencies
only; none may become an import dependency of the core. The complete dependency
graph and build command are in `packages/README.md`.

### Core Runtime dependency boundary

The core Runtime (`agent/kernel`, `agent/harness`, `agent/runtime`,
`agent/verification`) must remain importable without concrete capability packs,
FastAPI, SQLAlchemy, Playwright, LiteLLM, Knowledge/LangChain, Docker, MCP or
other optional periphery. `agent/runtime/__init__.py` is a lazy public facade;
importing it must not eagerly import `agent.tools` or provider implementations.
`tests/guard/test_core_dependency_boundaries.py` enforces this direction.

The base project dependencies stay at Pydantic and PyYAML. Optional runtime
profiles are declared in `pyproject.toml` under `control-plane`,
`model-litellm`, `browser`, `knowledge`, `capabilities` and `dev`. A capability
whose optional profile is not installed must be reported as unavailable rather
than silently falling back to another environment.

## Repository hygiene rules

- There is one V3 implementation of each runtime responsibility. Do not keep a
  "frozen" or compatibility copy in the V3 branch.
- New capability packs, adapters, roles, presets or Skills do not modify Kernel,
  Judge, settlement, model-action parsing or frontend domain workflows.
- Product directories contain production code only. Test gates, fixtures and
  baseline manifests remain under `tests/`.
- Avoid monolithic aggregate files. Split by ownership boundary when a module
  mixes unrelated responsibilities instead of growing a facade indefinitely.
- `skills/` and `knowledge/` are external capability sources, not repository
  cleanup targets.
