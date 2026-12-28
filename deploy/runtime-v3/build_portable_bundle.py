"""Build a deterministic minimal Runtime V3 portable archive."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import tarfile
from pathlib import Path


SCHEMA_VERSION = "netsec.runtime_v3.portable_bundle/1"
BUNDLE_ROOT = "netsec-runtime-v3-portable"
SIZE_BUDGET_BYTES = 8 * 1024 * 1024
ROOT = Path(__file__).resolve().parents[2]
BUNDLE_VERSION = (ROOT / "VERSION").read_text(encoding="utf-8").strip()


_DIRECTORIES = {
    "python/netsec_runtime_v3_contracts": ROOT
    / "packages"
    / "contracts"
    / "netsec_runtime_v3_contracts",
    "python/agent/kernel": ROOT / "agent" / "kernel",
    "python/agent/harness": ROOT / "agent" / "harness",
    "python/agent/runtime": ROOT / "agent" / "runtime",
    "python/agent/providers": ROOT / "agent" / "providers",
    "python/agent/tools": ROOT / "agent" / "tools",
    "python/agent/verification": ROOT / "agent" / "verification",
    "python/netsec_runtime_v3_cli": ROOT
    / "services"
    / "cli"
    / "netsec_runtime_v3_cli",
    "python/netsec_execution_service": ROOT
    / "services"
    / "execution"
    / "netsec_execution_service",
}

_FILES = {
    "python/agent/__init__.py": ROOT / "agent" / "__init__.py",
    "configs/runtime-v3/environment-profiles.yaml": ROOT
    / "configs"
    / "runtime-v3"
    / "environment-profiles.yaml",
    "configs/runtime-v3/domain-agents.yaml": ROOT
    / "configs"
    / "runtime-v3"
    / "domain-agents.yaml",
    "configs/runtime-v3/presets.yaml": ROOT
    / "configs"
    / "runtime-v3"
    / "presets.yaml",
    "configs/shared/model-pricing.json": ROOT
    / "configs"
    / "shared"
    / "model-pricing.json",
    "LICENSE": ROOT / "LICENSE",
    "NOTICE": ROOT / "NOTICE",
    "README.md": ROOT / "deploy" / "runtime-v3" / "portable" / "README.md",
    "Dockerfile": ROOT / "deploy" / "runtime-v3" / "portable" / "Dockerfile",
    "entrypoint.sh": ROOT / "deploy" / "runtime-v3" / "portable" / "entrypoint.sh",
}


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _source_files() -> dict[str, Path]:
    files: dict[str, Path] = {}
    for archive_root, source_root in _DIRECTORIES.items():
        for path in sorted(source_root.rglob("*")):
            if not path.is_file():
                continue
            relative = path.relative_to(source_root)
            if "__pycache__" in relative.parts or path.suffix in {".pyc", ".pyo"}:
                continue
            files[f"{archive_root}/{relative.as_posix()}"] = path
    for archive_path, source_path in _FILES.items():
        if not source_path.is_file():
            raise FileNotFoundError(source_path)
        files[archive_path] = source_path
    return dict(sorted(files.items()))


def _manifest(files: dict[str, Path]) -> dict[str, object]:
    components = [
        {
            "path": archive_path,
            "sha256": _sha256(source_path),
            "size": source_path.stat().st_size,
            "mode": "0755" if archive_path == "entrypoint.sh" else "0644",
        }
        for archive_path, source_path in files.items()
    ]
    return {
        "schema_version": SCHEMA_VERSION,
        "bundle_version": BUNDLE_VERSION,
        "python_requires": ">=3.13",
        "dependencies": [
            {"name": "pydantic", "constraint": "==2.12.4"},
            {"name": "PyYAML", "constraint": "==6.0.3"},
        ],
        "entrypoint": "./entrypoint.sh",
        "runtime_modes": [
            "sqlite_artifact_only",
            "openai_compatible_provider",
            "native_or_container_when_available",
            "platform_api_provider",
            "remote_mcp_provider",
            "quickjs_or_python_runtime",
        ],
        "system_dependencies": [
            "ca-certificates",
            "curl",
            "openssl",
            "file",
            "xxd",
            "binutils",
            "jq",
        ],
        "excluded": [
            "apps/web",
            "netsec_control_plane",
            "PostgreSQL runtime",
            "full Kali VM",
            "skills library",
            "repository artifacts",
        ],
        "size_budget_bytes": SIZE_BUDGET_BYTES,
        "components": components,
    }


def _tar_info(name: str, *, size: int, mode: int = 0o644) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name=name)
    info.size = size
    info.mode = mode
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.mtime = 0
    info.pax_headers = {}
    return info


def build_portable_bundle(
    output: str | Path,
    *,
    source_root: str | Path | None = None,
) -> dict[str, object]:
    del source_root  # The checked-in source root is the single build authority.
    destination = Path(output).resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    files = _source_files()
    manifest = _manifest(files)
    manifest_bytes = (
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")

    raw_tar = io.BytesIO()
    with tarfile.open(fileobj=raw_tar, mode="w", format=tarfile.GNU_FORMAT) as archive:
        for archive_path, source_path in files.items():
            content = source_path.read_bytes()
            info = _tar_info(
                f"{BUNDLE_ROOT}/{archive_path}",
                size=len(content),
                mode=0o755 if archive_path == "entrypoint.sh" else 0o644,
            )
            archive.addfile(info, io.BytesIO(content))
        info = _tar_info(
            f"{BUNDLE_ROOT}/PORTABLE_MANIFEST.json",
            size=len(manifest_bytes),
        )
        archive.addfile(info, io.BytesIO(manifest_bytes))

    compressed = io.BytesIO()
    with gzip.GzipFile(
        filename="",
        mode="wb",
        fileobj=compressed,
        compresslevel=9,
        mtime=0,
    ) as stream:
        stream.write(raw_tar.getvalue())
    payload = compressed.getvalue()
    if len(payload) > SIZE_BUDGET_BYTES:
        raise ValueError(
            f"portable bundle exceeds size budget: {len(payload)} > {SIZE_BUDGET_BYTES}"
        )
    temporary = destination.with_suffix(destination.suffix + ".tmp")
    temporary.write_bytes(payload)
    os.replace(temporary, destination)
    manifest["archive_sha256"] = hashlib.sha256(payload).hexdigest()
    manifest["archive_size_bytes"] = len(payload)
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        default=str(ROOT / "dist" / "netsec-runtime-v3-portable.tar.gz"),
    )
    args = parser.parse_args(argv)
    manifest = build_portable_bundle(args.output)
    print(
        json.dumps(
            {
                "output": str(Path(args.output).resolve()),
                "sha256": manifest["archive_sha256"],
                "size_bytes": manifest["archive_size_bytes"],
                "components": len(manifest["components"]),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
