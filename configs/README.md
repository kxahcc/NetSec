# NetSec configuration layout

`configs/` contains committed, read-only product definitions. The Web console
never writes these files. Operator-specific changes live under `runtime/config`
and secrets under `runtime/secrets`, both ignored by Git.

## Runtime V3 product configuration

`configs/runtime-v3/` is the production configuration authority for Runtime V3:

| File | Contract | Purpose |
| --- | --- | --- |
| `control-plane.yaml` | `netsec.runtime_v3_control_plane_defaults/1` | Product control-plane, Knowledge retrieval policy defaults and committed external MCP connector catalog |
| `defaults.yaml` | `netsec.runtime_v3_defaults/1` | Default execution environment profile, SQLite/workspace/artifact/memory paths, context budgets and default capability packs |
| `environment-profiles.yaml` | `netsec.runtime_v3_environment_profiles/1` | Local Full Kali, Container Portable, Platform Sandbox / Remote MCP capability profiles |
| `external-tools.yaml` | `netsec.runtime_v3_external_tools/1` | Reviewed declarative external CLI capability definitions; operator additions are merged from runtime config |
| `presets.yaml` | `netsec.runtime_v3_presets/1` | Starting organizational postures (`main`, `general`, `assessment`, `ctf`, `benchmark`) with tool, context, memory and delegation policy |
| `domain-agents.yaml` | `netsec.runtime_v3_domain_agents/3` | Canonical Domain Roles, Skills and capability mappings |
| `adapters.yaml` | `netsec.runtime_v3_adapters/1` | Declarative benchmark/competition adapters and official Evaluator bindings |

Adding a target, benchmark or capability pack should happen through these data
contracts and capability code, never through Kernel, Judge, settlement or model
command parsing changes.

### Adapter profiles and task manifests

- `binding_mode: self_contained` keeps the legacy single-file adapter shape: one
  objective, target policy, optional managed target and evaluator contract.
- `binding_mode: task_manifest` declares a reusable family profile. It owns the
  evaluator endpoint, target lifecycle, environment and allowed capability
  surface, while each task package supplies an inert
  `netsec-task-manifest.json` with objective, target overrides and optional
  `managed_target`.
- Operators may place additions or replacements in untracked
  `runtime/config/adapters.yaml`; the control plane merges that file over the
  committed catalog and reloads changed files on the next catalog/run access.
- Task packages are installed through the normal bounded upload route. A valid
  manifest is catalogued as `task-package:<package_name>` and can be preflighted
  before launch. Package code is never executed or interpreted as workflow.

The committed Knowledge default is local **BM25** with SQLite/SQL graph expansion.
Embedding, reranker, OpenSearch and model-backed query/graph planners are optional
Hybrid-mode lanes and are disabled by default to avoid local vector-model cost.

## Shared operational definitions

`configs/shared/` is intentionally small and contains only reviewed data with a
live V3 consumer:

| File | Consumer | Notes |
| --- | --- | --- |
| `model-pricing.json` | Model configuration and costing endpoints | Fallback pricing baseline; LiteLLM cost data remains primary |
| `provider-probes.yaml` | Provider credential checks | Declared usability probes for credential services |

V2 workflows, payload libraries, host state machines and stage gates are not
part of this directory. They remain in Git history on the retired V2 branch.

## Test-only assets are not product configuration

Gate manifests and acceptance baselines belong under `tests/fixtures/runtime-v3/`:

- `tests/fixtures/runtime-v3/r1-gate.json`
- `tests/fixtures/runtime-v3/metrics-baseline.json`
- `tests/fixtures/runtime-v3/capability-baseline.json`
- `tests/fixtures/runtime-v3/regression-baseline.json`
- `tests/fixtures/runtime-v3/phase3-acceptance.json`

Do not place test manifests, coverage baselines or fixture data in `configs/`.

## Runtime state (not committed)

| Runtime path | Managed data |
| --- | --- |
| `runtime/config/system.json` | Database, embedding, vector index, reranker, search index, graph and object storage |
| `runtime/config/model-provider.json` | Default model route and Role model routes |
| `runtime/config/mcp-connectors.yaml` | External MCP servers, approval state and discovered catalogs |
| `runtime/config/environment-profiles.yaml` | Operator execution-environment overlay (including reviewed SSH VM profiles), merged over the committed profiles |
| `runtime/config/external-tools.yaml` | Operator external CLI tool registry, merged over the committed empty registry by capability ID |
| `runtime/secrets/system.env` | Database/RAG/backend credentials |
| `runtime/secrets/model-provider.env` | Model provider credentials |
| `runtime/secrets/mcp-connectors.env` | Optional MCP connector credentials |
| `runtime/state/netsec-runtime-v3.sqlite3` | Runtime V3 canonical events, Runs, evidence, reports and memory |
| `runtime/runtime-v3-workspaces/` | Per-Run bounded workspaces |
| `runtime/runtime-v3-packages/` | Inert uploaded task-package archives |
| `runtime/runtime-v3-project-materials/` | Project-owned files, extracted archives and Git repositories used to seed Run workspaces |
| `artifacts/runtime-v3/` | Artifacts, excerpts and exported evidence |

## Maintenance rules

1. Production V3 configuration stays in `configs/runtime-v3/`; shared tables
   stay in `configs/shared/` only while a named V3 consumer loads them.
2. A new config key requires a named reader and a contract test. Unread keys are
   removed instead of documented as decoration.
3. Secrets are always referenced through `*_env` secret names, never embedded in
   committed configuration.
4. Model pricing, provider probes and capability manifests are reviewed data;
   operator overrides belong in `runtime/config/`.
5. Moving or deleting a configuration file requires updating every loader,
   deployment manifest and test in the same change.
