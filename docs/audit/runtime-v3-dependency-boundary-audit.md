# Runtime V3 Core Dependency Boundary Audit

Status: **PARTIAL — core and minimal control-plane startup boundary verified; full physical distribution split remains open**

## Completed in this pass

- `agent/runtime/__init__.py` is now a lazy public facade. Importing
  `agent.runtime` no longer loads `agent.tools`, provider implementations or
  optional stacks.
- Core capability policy helpers moved to `agent/kernel/capability_policy.py`.
- Native control-tool schemas and visibility validation moved to
  `agent/kernel/control_tool_registry.py`.
- URL/workspace safety helpers moved to `agent/runtime/text_safety.py` and
  `agent/runtime/workspace_safety.py`; tool modules re-export them for
  existing callers.
- `tests/guard/test_core_dependency_boundaries.py` enforces zero imports from
  `agent.tools` or optional stacks from `agent/kernel`, `agent/harness`,
  `agent/runtime` and `agent/verification`.
- `pyproject.toml` now exposes `control-plane`, `model-litellm`, `browser`,
  `knowledge`, `capabilities` and `dev` optional dependency groups.
- `bootstrap-control-plane.sh` now supports `NETSEC_INSTALL_PROFILE=core`,
  `control-plane`, `production` and `full`; `full` remains the compatibility
  default while source smoke tests are skipped when `pytest` is not installed.
- Knowledge model imports and RAG/LangChain modules are lazy; the default
  BM25/SQL-graph path and the control-plane app can initialize without
  LangChain/LangGraph, Neo4j, OpenSearch, MarkItDown, Playwright, LiteLLM,
  scikit-learn or rank-bm25 installed.
- The headless `netsec` CLI parser imports with the same optional stacks
  blocked, so core-only installs are not tied to the control-plane profile.
- Frontend role-model wording now states that project/session/Run and parent
  agent selections override role defaults, and AntD deprecated props were
  removed across TSX components.

## Evidence

- `tests/guard/test_core_dependency_boundaries.py`: passed.
- Targeted backend regression: 147 passed (core policy/contract/context/evidence).
- Targeted control-plane and architecture regression: 101 passed.
- Frontend production build passed after the latest i18n/UI changes.
- Combined project-material/API/knowledge/remote-workspace/core-guard/
  architecture/frontend-contract run: 180 passed.

## Still open before final dependency closure

- Capability-pack code remains in the `agent.tools` package inside the same
  source distribution even though its optional dependencies are now separable.
  Physical package/distribution separation is still required for a fully
  independent capability-pack release process.
- `requirements.txt` remains the compatibility aggregate bundle for legacy
  callers; the deployment bootstrap now resolves explicit optional profiles.
