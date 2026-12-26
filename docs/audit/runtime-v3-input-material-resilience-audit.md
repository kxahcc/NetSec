# Runtime V3 Project Material Resilience and Credential Audit

Status: **IMPLEMENTED, TARGETED-TESTED, AND REMOTE WORKSPACE LIVE-VERIFIED; encrypted-credential Git clone remains open**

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

## Remote Kali verification

- Deployed revision `7c758155affe`; `/health` reports `status=ok` and `/app/`
  returns HTTP 200.
- Real SSH workspace roundtrip against Kali passed with staging, remote
  modify/add/delete, local conflict preservation, hash readback, and cleanup:
  `added=1, modified=2, deleted=1, conflicts=1`.
- User-space tooling installed and discoverable by the running control plane:
  `semgrep 1.190.0`, `volatility3 2.28.2`, `checksec 2.6.0`, `QuickJS
  2025-04-26`, `z3 5.5.0`, `ldap3 2.9.1`, `AWS CLI 2.44.8`, `kubectl 1.38.0`,
  `Azure CLI 2.94.1`, `gdb 18.1`, `afl-fuzz 5.03c`, `Ghidra 12.2`, `jadx 1.5.7`.
- `check-tooling.sh --json` now reports `required_missing=1` (only `gcloud`).
  `dl.google.com` is unreachable from both the host and Kali; SageMath has no
  Kali package candidate. Those two remain honestly unavailable.

## Still open

- Real Kali SSH Git clone with an encrypted private key has not been
  live-tested because no authorized private repository/key pair was supplied;
  the key-unlock and credential-environment paths are unit-tested with both an
  injected decryptor and the real `ssh-keygen` executable.
- Remote Python/browser capability providers and the four `post_R5_extension`
  capability domains remain as listed in the roadmap; G5.4B external live and
  G5.5B release freeze remain blocked by external credentials/adapter inputs.
