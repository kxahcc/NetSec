# Runtime V3 Repository Lifecycle and Cleanup Guide

Runtime V3 has one maintained source tree and several distinct classes of local state.
Only product source, reviewed configuration, contracts, tests and current design/audit
documents belong in Git. Generated state must have a declared lifecycle and a safe cleanup
boundary.

## Ownership and retention

| Path | Git | Owner | Lifecycle |
| --- | --- | --- | --- |
| `agent/`, `services/`, `packages/`, `apps/web/src/` | tracked | product maintainers | Add through normal review and tests |
| `configs/runtime-v3/`, `configs/shared/` | tracked | product maintainers | Reviewed defaults; operator overlays live under `runtime/` |
| `docs/design/`, `docs/runtime-v3-contracts/`, `docs/deployment/` | tracked | design/contract owners | Current truth only; no dated amendment logs |
| `docs/audit/` | tracked | verification owners | Append-only evidence and closure history |
| `tests/` | tracked | verification owners | Fixtures and gates remain under their owning test directory |
| `skills/`, `knowledge/` | tracked/ignored by content | capability owners | External capability corpora; never prune as repository debt |
| `runtime/config/`, `runtime/secrets/` | ignored | local operator | Durable operator configuration and write-only secrets; back up before replacing a machine |
| `runtime/state/` | ignored | local operator | Durable SQLite and recovery state; never delete with temporary cleanup |
| `runtime/gates/`, `runtime/tmp/`, `runtime/diagnostics/`, `runtime/ui-audit*` | ignored | development/verification | Disposable generated output; prune only after a stage or explicit operator request |
| `runtime/evidence/`, `runtime/host-runs/`, `runtime/reports/`, `runtime/logs/` | ignored | local operator/runtime | Retain according to operational need; never treat as source or package content |
| `.tmp/` | ignored | development tools | Pytest, Ruff, wheel and transfer temporaries; safe to remove after tests/builds |
| `output/`, `artifacts/` | ignored | acceptance/build tooling | Keep only evidence or artifacts needed for the current stage; remove packages and throwaway runs after use |
| `apps/web/node_modules/`, `apps/web/dist/` | ignored | frontend tooling | Rebuildable dependencies and build output; package the built app separately when releasing |
| `packages/*/build/`, `*.egg-info/` | ignored | setuptools | Removed by the distribution build script after each wheel |
| `ref/` | ignored | local archive | Historical V2/reference material only; must not be imported by product code or tests |
| `.env`, `*.local`, secrets, private keys | ignored | local operator | Never commit or copy into release packages |

## Cleanup rules

1. Before a phase closes, stop local preview/control-plane processes and remove generated
   preview state.
2. Run the cleanup tool in dry-run mode first:

   ```bash
   python scripts/cleanup_dev_tmp.py --runtime-generated
   ```

   `--runtime-generated` is explicit and only considers `runtime/gates`, `runtime/tmp`,
   `runtime/diagnostics` and `runtime/ui-audit*`. It never touches `runtime/config`,
   `runtime/secrets`, `runtime/state`, `skills/`, `knowledge/`, `output/` or `artifacts/`.
3. Apply only after reviewing the dry-run report:

   ```bash
   python scripts/cleanup_dev_tmp.py --runtime-generated --apply
   ```

4. Build wheels with `python scripts/build_runtime_v3_distributions.py`; the script writes
   to `.tmp/wheels` and removes setuptools `build/` and `.egg-info` directories.
5. Do not add a scheduled cleanup daemon. A large stage boundary is the ownership point for
   cleanup; evidence that must survive belongs in `docs/audit/` or durable runtime state.

## Git and release boundary

- The root design document is migrated into `docs/design/` only at final V3 closure so
  links can be changed once and verified together.
- `runtime/`, `artifacts/`, `output/`, `.tmp/`, `ref/`, `apps/web/node_modules/` and
  `apps/web/dist/` must not be copied into a tracked source release unless a packaging
  script explicitly includes a bounded generated asset.
- A clean release is checked by `tests/unit/test_docs_layout.py`, the distribution
  boundary tests, the full release gate, wheel build inspection and Kali HEAD/health
  readback.
