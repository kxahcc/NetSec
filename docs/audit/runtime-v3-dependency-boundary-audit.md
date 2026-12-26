# Runtime V3 Core Dependency Boundary Audit

Status: **VERIFIED — core, optional capability, service and product distributions are physically separable and build independently**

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
- Eight independent setuptools projects now build from the same monorepo source
  without moving ownership out of the canonical repository map:
  `runtime-core`, `capabilities`, `execution`, `web-intel`, `skills`,
  `knowledge`, `control-plane` and `cli`. Their declared dependency graph is
  acyclic and package ownership is non-overlapping.
- `scripts/build_runtime_v3_distributions.py` built all eight wheels from a clean
  source tree. The core wheel contains only the contracts, Kernel, Harness,
  Runtime facade, environment/provider ports and verification layer with
  Pydantic/PyYAML dependencies; it contains no `agent.tools`, FastAPI,
  SQLAlchemy, Playwright, LiteLLM, Knowledge or CLI modules.
- An isolated virtual environment installed only the core wheel (with Pydantic/
  PyYAML supplied from the test environment) successfully imported
  `agent.kernel`, `agent.harness`, `agent.verification` and
  `netsec_runtime_v3_contracts`; `importlib.util.find_spec("agent.tools")`
  returned `None`.

## Evidence

- `tests/guard/test_core_dependency_boundaries.py`: passed.
- Targeted backend regression: 147 passed (core policy/contract/context/evidence).
- Targeted control-plane and architecture regression: 101 passed.
- Frontend production build passed after the latest i18n/UI changes.
- Combined project-material/API/knowledge/remote-workspace/core-guard/
  architecture/frontend-contract run: 180 passed.
- `tests/unit/test_runtime_v3_distribution_boundaries.py` and
  `tests/guard/test_core_dependency_boundaries.py`: 8 passed.
- `scripts/build_runtime_v3_distributions.py`: 8 wheels built successfully.

## Distribution boundary

`packages/README.md` records the release-unit dependency graph and build order.
The root `pyproject.toml` remains the developer/all-in-one compatibility package,
while release tooling builds the eight independent wheels under `packages/`.
`requirements.txt` remains an aggregate convenience file for legacy local
setups; it is not the core installation or release truth.
