#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
MANIFEST_PATH="$ROOT_DIR/NETSEC_PACKAGE_MANIFEST.json"
STRICT_CLEAN=0

usage() {
  cat <<'EOF'
Usage: bash deploy/scripts/kali/verify-package.sh [--strict-clean]

Read-only verification for a NetSec Agent Runtime V3 Windows-to-Kali package.

Checks:
  - embedded NETSEC_PACKAGE_MANIFEST.json exists and has the expected schema
  - embedded NETSEC_SBOM.cdx.json exists and has the expected SBOM marker
  - required source, docs, deploy, Web, contract and service paths are present
  - generated/runtime directories are absent, or warned in non-strict mode
  - key shell scripts are syntactically valid

This script does not install packages, start services, call models, or run tools.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --strict-clean)
      STRICT_CLEAN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ ! -f "$MANIFEST_PATH" ]]; then
  echo "Package manifest is missing: $MANIFEST_PATH" >&2
  echo "Create the package with deploy/scripts/host/package-runtime-v3-for-kali.ps1 from Windows." >&2
  exit 1
fi

python3 - "$ROOT_DIR" "$MANIFEST_PATH" "$STRICT_CLEAN" <<'PY'
from __future__ import annotations

import json
import sys
from pathlib import Path


root = Path(sys.argv[1]).resolve()
manifest_path = Path(sys.argv[2]).resolve()
strict_clean = sys.argv[3] == "1"

manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
errors: list[str] = []
warnings: list[str] = []

if manifest.get("schema_version") != "netsec.kali_package_manifest/1":
    errors.append(f"unexpected manifest schema: {manifest.get('schema_version')!r}")

sbom_entry = str((manifest.get("sbom") or {}).get("entry") or "NETSEC_SBOM.cdx.json")
sbom_path = root / sbom_entry
if not sbom_path.exists():
    errors.append(f"SBOM missing: {sbom_entry}")
else:
    try:
        sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001 - verifier reports exact parse failure to operator.
        errors.append(f"SBOM is not valid JSON: {exc}")
    else:
        if sbom.get("bomFormat") != "CycloneDX":
            errors.append(f"unexpected SBOM bomFormat: {sbom.get('bomFormat')!r}")
        properties = sbom.get("properties") or []
        if not any(item.get("name") == "netsec:schema_version" and item.get("value") == "netsec.sbom/1" for item in properties if isinstance(item, dict)):
            errors.append("SBOM does not contain netsec.sbom/1 marker")

required_paths = list(manifest.get("required_paths") or [])
for rel in required_paths:
    candidate = (root / rel).resolve()
    try:
        candidate.relative_to(root)
    except ValueError:
        errors.append(f"required path escapes package root: {rel}")
        continue
    if not candidate.exists():
        errors.append(f"required path missing: {rel}")

generated_dirs = [
    "artifacts",
    "runtime",
    "ref",
    "netsec_agent.egg-info",
    "apps/web/node_modules",
]
for rel in generated_dirs:
    candidate = root / rel
    if candidate.exists():
        message = f"generated/runtime path present: {rel}"
        if strict_clean:
            errors.append(message)
        else:
            warnings.append(message)

for rel in (
    "services/control_plane/netsec_legacy_v2_runtime",
    "tests/fixtures/netsec_legacy_v2_runtime",
):
    if (root / rel).exists():
        errors.append(f"retired legacy runtime source is present in package: {rel}")

web_index = root / "apps/web/dist/index.html"
if not web_index.is_file():
    errors.append("prebuilt frontend is missing: apps/web/dist/index.html")
else:
    import re

    html = web_index.read_text(encoding="utf-8", errors="replace")
    asset_refs = sorted(set(re.findall(r"/app/(assets/[A-Za-z0-9._/-]+)", html)))
    if not asset_refs:
        errors.append("prebuilt frontend index does not reference /app/assets/*")
    for ref in asset_refs:
        if not (root / "apps/web/dist" / ref).is_file():
            errors.append(f"prebuilt frontend asset is missing: {ref}")

source = manifest.get("source") or {}
commit = str(source.get("commit") or "")
branch = str(source.get("branch") or "")
if not commit or len(commit) < 12:
    errors.append("manifest source.commit is missing or too short")
if not branch:
    warnings.append("manifest source.branch is empty")
if source.get("dirty"):
    message = "manifest was created while the source working tree was dirty; package cannot be treated as an exact source snapshot"
    (errors if strict_clean else warnings).append(message)

entrypoints = list(manifest.get("kali_entrypoints") or [])
if not any("bootstrap-control-plane.sh" in item for item in entrypoints):
    errors.append("manifest does not list bootstrap-control-plane.sh entrypoint")
if not any("verify-package.sh" in item for item in entrypoints):
    errors.append("manifest does not list verify-package.sh entrypoint")

if errors:
    print("NetSec Runtime V3 package verification failed:", file=sys.stderr)
    for item in errors:
        print(f"  - {item}", file=sys.stderr)
    if warnings:
        print("Warnings:", file=sys.stderr)
        for item in warnings:
            print(f"  - {item}", file=sys.stderr)
    sys.exit(1)

print("NetSec Runtime V3 package manifest:")
print(f"  package: {manifest.get('package_name', 'unknown')}")
print(f"  branch:  {branch or 'unknown'}")
print(f"  commit:  {commit[:12] if commit else 'unknown'}")
print(f"  required paths checked: {len(required_paths)}")
print(f"  SBOM:    {sbom_entry}")
if warnings:
    print("Warnings:")
    for item in warnings:
        print(f"  - {item}")
PY

for script in \
  "$ROOT_DIR/deploy/scripts/kali/bootstrap-control-plane.sh" \
  "$ROOT_DIR/deploy/scripts/kali/bootstrap-kali-product.sh" \
  "$ROOT_DIR/deploy/scripts/kali/bootstrap-knowledge-stack.sh" \
  "$ROOT_DIR/deploy/scripts/kali/bootstrap-mcp-connectors.sh" \
  "$ROOT_DIR/deploy/scripts/kali/run-mcp-connector.sh" \
  "$ROOT_DIR/deploy/scripts/kali/import-cyberstrike-knowledge.sh" \
  "$ROOT_DIR/deploy/scripts/kali/check-tooling.sh"; do
  if [[ -f "$script" ]]; then
    bash -n "$script"
  fi
done

echo "Shell entrypoint syntax checks passed."
echo "Package verification completed. Next: bash deploy/scripts/kali/bootstrap-control-plane.sh"
echo "After bootstrap, run: bash deploy/scripts/kali/check-tooling.sh --json"
