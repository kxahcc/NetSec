# NetSec configuration layout

`configs/` contains committed, read-only product definitions. The Web console
never writes these files. Operator-specific changes live under `runtime/config`
and secrets under `runtime/secrets`, both ignored by Git.

## Runtime V3 product configuration

`configs/runtime-v3/` is the production configuration authority for Runtime V3:

| File | Contract | Purpose |
| --- | --- | --- |
| `defaults.yaml` | `netsec.runtime_v3_defaults/1` | Default execution environment profile, SQLite/workspace/artifact/memory paths, context budgets and default capability packs |
| `environment-profiles.yaml` | `netsec.runtime_v3_environment_profiles/1` | Local Full Kali, Container Portable, Platform Sandbox / Remote MCP capability profiles |
| `presets.yaml` | `netsec.runtime_v3_presets/1` | Starting organizational postures (`main`, `general`, `assessment`, `ctf`, `benchmark`) with tool, context, memory and delegation policy |
| `domain-agents.yaml` | `netsec.runtime_v3_domain_agents/2` | Domain Roles, legacy role aliases and capability mappings |
| `adapters.yaml` | `netsec.runtime_v3_adapters/1` | Declarative benchmark/competition adapters and official Evaluator bindings |

Adding a target, benchmark or capability pack should happen through these data
contracts and capability code, never through Kernel, Judge, settlement or model
command parsing changes.

## Shared definitions still consumed by the current control plane

`configs/shared/` contains reviewed data shared with the current control-plane
and tool layers. Some entries are transitional V2-era tables that are still
loaded while their legacy consumers remain; they are not Runtime V3 Kernel
policy and must be retired with their consumers rather than silently treated as
V3 contracts.

| File | Current consumer | Notes |
| --- | --- | --- |
| `runtime.defaults.yaml` | Shared control-plane bootstrap/settings | Legacy bootstrap defaults; V3 runtime defaults are in `configs/runtime-v3/defaults.yaml` |
| `tool-registry.yaml` | Native tool runtime, MCP/skill discovery | Reviewed tool adapter manifest; binary presence alone never makes a tool callable |
| `tool-policy.yaml` | Current control-plane readiness/task projection | Transitional V2 policy table; not V3 preset/role authority |
| `model-hints.yaml` | Current control-plane model projection | Transitional node-level hints; V3 Role models come from `configs/runtime-v3/domain-agents.yaml` and model routes |
| `skill-family-rules.yaml` | Current control-plane knowledge context | Transitional keyword-to-skill rules |
| `model-pricing.json` | Costing and governance endpoints | Fallback pricing baseline; LiteLLM cost map remains primary |
| `provider-probes.yaml` | Provider credential checks | Declared usability probes for credential services |
| `cve-curated.json` | CVE intelligence tool | Reviewed offline component/version/CVE baseline |
| `recon/resolvers.txt` | Recon tooling reference seed | Resolver pool data |
| `recon/subdomains-common.txt` | Recon tooling reference seed | Common subdomain label seed |

Legacy shared data files still loaded by the V2 evidence/payload services:

| File | Current consumer | Notes |
| --- | --- | --- |
| `evidence-standards.yaml` | V2 judgement ledger only | Retires with the V2 evidence/judgement chain |
| `payload-library.json` | V2 payload generator / learned payload API | Retires with the V2 payload workflow |

## Test-only assets are not product configuration

Gate manifests and acceptance baselines belong under `tests/fixtures/runtime-v3/`:

- `tests/fixtures/runtime-v3/r1-gate.json`
- `tests/fixtures/runtime-v3/metrics-baseline.json`
- `tests/fixtures/runtime-v3/capability-baseline.json`
- `tests/fixtures/runtime-v3/regression-baseline.json`

Do not place test manifests, coverage baselines or fixture data in `configs/`.

## Runtime state (not committed)

| Runtime path | Managed data |
| --- | --- |
| `runtime/config/system.json` | Database, embedding, vector index, reranker, search index, graph and object storage |
| `runtime/config/model-provider.json` | Default model route and Role model routes |
| `runtime/config/mcp-connectors.yaml` | External MCP servers, approval state and discovered catalogs |
| `runtime/secrets/system.env` | Database/RAG/backend credentials |
| `runtime/secrets/model-provider.env` | Model provider credentials |
| `runtime/secrets/mcp-connectors.env` | Optional MCP connector credentials |
| `runtime/state/netsec-runtime-v3.sqlite3` | Runtime V3 canonical events, Runs, evidence, reports and memory |
| `runtime/runtime-v3-workspaces/` | Per-Run bounded workspaces |
| `artifacts/runtime-v3/` | Artifacts, excerpts and exported evidence |

## Maintenance rules

1. Production configuration stays in `configs/runtime-v3/`; shared/transitional
   tables stay in `configs/shared/` only while a named consumer loads them.
2. A new config key requires a named reader and a contract test. Unread keys are
   removed instead of documented as decoration.
3. Secrets are always referenced through `*_env` secret names, never embedded in
   committed configuration.
4. Model pricing, provider probes and capability manifests are reviewed data;
   operator overrides belong in `runtime/config/`.
5. Moving or deleting a configuration file requires updating every loader,
   deployment manifest and test in the same change.
