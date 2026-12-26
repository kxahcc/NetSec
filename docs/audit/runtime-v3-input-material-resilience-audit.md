# Runtime V3 Project Material Resilience and Credential Audit

Status: **IMPLEMENTED AND TARGETED-TESTED; remote live acceptance remains open**

## Completed in this pass

- Failed project uploads are persisted as `ProjectMaterialRecord`
  (`status=failed`) with a bounded error, filename/kind metadata and no retained
  file payload.
- Failed Git imports are persisted with non-secret retry metadata (`repository_url`,
  `source_ref`, credential reference/kind only; no credential secret).
- Failed materials are excluded from the Run material manifest and cannot be
  previewed as ready content.
- `POST /runtime-v3/projects/{project_id}/materials/{material_id}:retry` retries a
  failed Git import, updates failure evidence on another failure, and archives
  the old failed record after a successful retry.
- The project materials panel displays failed material state and reason,
  retries Git imports, and provides re-upload for failed uploads.
- Passphrase-protected SSH private keys are unlocked in a temporary directory
  through `ssh-keygen` with an ephemeral askpass helper; the passphrase is never
  placed in process argv, logs, records or the material store.
- The Git credential UI now accepts an optional private-key passphrase and
  encodes it only into the encrypted Secret Store payload.

## Evidence

- `tests/unit/test_runtime_v3_project_materials.py`: upload failure persistence,
  Git retry/archive, injected decryptor and real `ssh-keygen` unlock tests.
- `tests/unit/test_runtime_v3_product_api.py` and `tests/unit/test_runtime_v3_api.py`:
  project material and product API regressions passed.
- `tests/unit/test_knowledge_*.py` and `tests/guard/test_core_dependency_boundaries.py`:
  combined targeted run including material, workspace, API, guard and
  architecture regressions: `180 passed`.
- `npm --prefix apps/web run build`: passed after the material retry and
  passphrase UI changes.

## Still open

- Real Kali SSH Git clone with an encrypted key and real remote workspace
  staging/pull have not been live-tested in this pass.
- Remote Python/browser capability providers and the four `post_R5_extension`
  capability domains remain as listed in the roadmap; G5.4B external live and
  G5.5B release freeze remain blocked by external credentials/adapter inputs.
