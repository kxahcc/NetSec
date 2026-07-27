#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="${1:-$(pwd)}"
CONTROL_PLANE_URL="${NETSEC_CONTROL_PLANE_URL:-http://127.0.0.1:8000}"
BUNDLE_ROOT="$REPO_DIR/knowledge/import-sources/cyberstrike"
MANIFEST="$BUNDLE_ROOT/manifest.json"

cd "$REPO_DIR"

if [[ ! -f "$MANIFEST" ]]; then
  echo "CyberStrike Knowledge manifest not found: $MANIFEST" >&2
  exit 2
fi
if ! curl -fsS "$CONTROL_PLANE_URL/health" >/dev/null; then
  echo "Control plane is not reachable at $CONTROL_PLANE_URL." >&2
  exit 2
fi

"${REPO_DIR}/.venv/bin/python" - "$MANIFEST" <<'PY' | while IFS=$'\t' read -r path source_id title; do
import hashlib
import json
import sys
from pathlib import Path

manifest_path = Path(sys.argv[1]).resolve()
manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
bundle_root = manifest_path.parent
for dataset in manifest["datasets"]:
    for bundle in dataset["bundles"]:
        bundle_path = (bundle_root / bundle["path"]).resolve()
        if not bundle_path.is_relative_to(bundle_root) or not bundle_path.is_file():
            raise SystemExit(f"Knowledge bundle is missing or escapes the import root: {bundle['path']}")
        actual_hash = hashlib.sha256(bundle_path.read_bytes()).hexdigest()
        if actual_hash != bundle["sha256"]:
            raise SystemExit(
                f"Knowledge bundle hash mismatch for {bundle['path']}: expected {bundle['sha256']}, got {actual_hash}"
            )
        print("\t".join((bundle["path"], bundle["recommended_source_id"], bundle["recommended_title"])))
PY
  echo "Uploading $source_id from $path"
  curl -fsS -X POST \
    -F "file=@$BUNDLE_ROOT/$path;type=text/plain" \
    -F "actor_id=kali-cyberstrike-import" \
    -F "document_id=$source_id" \
    -F "source_id=$source_id" \
    -F "title=$title" \
    -F "summary=Reviewed CyberStrike upstream MITRE or NIST source bundle." \
    -F "tags=cyberstrike,security-standard,threat-knowledge" \
    -F "source_type=upstream" \
    -F "trust_level=upstream_reviewed" \
    "$CONTROL_PLANE_URL/knowledge/documents:upload" >/dev/null
done

echo "All CyberStrike bundles are queued. Monitor ingestion on the Web Knowledge page."
echo "Review graph candidates before publication, then rebuild and test the Knowledge index."
