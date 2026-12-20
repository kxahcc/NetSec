# NetSec Runtime V3 Contracts

`netsec_runtime_v3_contracts` is the single typed contract package shared by the
Agent Runtime V3 core, platform services, headless CLI and React ViewModel.

| Module | Responsibility |
| --- | --- |
| `models.py` | Run, task, action, capability, evidence, claim, verdict, finding, evaluator, report, project-material context and ViewModel contracts |
| `capability_results.py` | Cross-service normalized capability assets, coverage, signals, delivery and constructor helpers |
| `base_tools.py` | Resident base capability identity and environment-support semantics |
| `live_context_contracts.py` | Live-target policy, mutation mode and raw-execution contracts |
| `memory_contracts.py` | Layered memory records, trust status and audit actions |
| `harness_metrics_contracts.py` | Context, cache, delegation, memory and recovery metrics |
| `model_surface.py` | Platform-only fields excluded from model-visible projections |

Rules:

- This package contains Runtime V3 contracts only. V2 contracts, runtime selectors,
  workflow schemas and compatibility re-exports are retired.
- Unknown fields fail closed unless a contract explicitly declares an extension map.
- Platform authority, model-visible projections and evidence identity remain typed
  boundaries; callers must not reconstruct model command DSLs from contract data.
- Contract changes require fail-first tests, a web/CLI/API compatibility review and
  an update to the authoritative requirement ledger when behavior changes.
