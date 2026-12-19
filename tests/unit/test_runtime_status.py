from __future__ import annotations

import sys
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

import netsec_control_plane.runtime_status as runtime_status  # noqa: E402
from netsec_control_plane.runtime_status import (  # noqa: E402
    build_runtime_metadata,
    control_plane_contract,
)


def test_build_metadata_prefers_frozen_process_environment(monkeypatch) -> None:
    monkeypatch.setenv("NETSEC_BUILD_COMMIT", "a" * 40)
    monkeypatch.setenv("NETSEC_CHECKOUT_HEAD", "a" * 40)
    monkeypatch.setenv("NETSEC_BUILD_REVISION", "aaaaaaaaaaaa")
    monkeypatch.setenv("NETSEC_BUILD_TIME", "2026-11-18T00:00:00+00:00")
    monkeypatch.setenv("NETSEC_BUILD_DIRTY", "false")
    monkeypatch.setenv("NETSEC_BUILD_DIRTY_FILE_COUNT", "0")
    build_runtime_metadata.cache_clear()

    try:
        metadata = build_runtime_metadata()
        contract = control_plane_contract()
    finally:
        build_runtime_metadata.cache_clear()

    assert metadata["commit"] == "a" * 40
    assert metadata["checkout_head"] == "a" * 40
    assert metadata["build_revision"] == "aaaaaaaaaaaa"
    assert metadata["started_at"] == "2026-11-18T00:00:00+00:00"
    assert metadata["dirty"] is False
    assert metadata["dirty_file_count"] == 0
    assert metadata["source"] == "environment"
    assert contract.build_revision == "aaaaaaaaaaaa"


def test_build_metadata_reports_dirty_count_without_failing_health(monkeypatch) -> None:
    monkeypatch.setenv("NETSEC_BUILD_COMMIT", "b" * 40)
    monkeypatch.setenv("NETSEC_BUILD_DIRTY", "true")
    monkeypatch.setenv("NETSEC_BUILD_DIRTY_FILE_COUNT", "3")
    build_runtime_metadata.cache_clear()

    try:
        metadata = build_runtime_metadata()
    finally:
        build_runtime_metadata.cache_clear()

    assert metadata["dirty"] is True
    assert metadata["dirty_file_count"] == 3


def test_build_metadata_reads_the_embedded_package_manifest(
    monkeypatch,
    tmp_path: Path,
) -> None:
    monkeypatch.delenv("NETSEC_BUILD_COMMIT", raising=False)
    monkeypatch.delenv("NETSEC_CHECKOUT_HEAD", raising=False)
    monkeypatch.delenv("NETSEC_BUILD_DIRTY", raising=False)
    monkeypatch.setattr(runtime_status, "_git_output", lambda *_args: "")
    (tmp_path / "NETSEC_PACKAGE_MANIFEST.json").write_text(
        json.dumps(
            {
                "package_name": "netsec-test-package",
                "source": {
                    "commit": "c" * 40,
                    "dirty": False,
                    "branch": "phase-r/v2",
                },
            }
        ),
        encoding="utf-8",
    )
    build_runtime_metadata.cache_clear()

    try:
        metadata = build_runtime_metadata(str(tmp_path))
    finally:
        build_runtime_metadata.cache_clear()

    assert metadata["commit"] == "c" * 40
    assert metadata["checkout_head"] == "c" * 40
    assert metadata["source"] == "package_manifest"
    assert metadata["package_name"] == "netsec-test-package"
    assert metadata["package_sha256"] == ""
    assert metadata["manifest_sha256"]


def test_build_metadata_uses_exact_archive_hash_from_environment(
    monkeypatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(runtime_status, "_git_output", lambda *_args: "")
    monkeypatch.setenv("NETSEC_PACKAGE_SHA256", "D" * 64)
    (tmp_path / "NETSEC_PACKAGE_MANIFEST.json").write_text("{}", encoding="utf-8")
    build_runtime_metadata.cache_clear()

    try:
        metadata = build_runtime_metadata(str(tmp_path))
    finally:
        build_runtime_metadata.cache_clear()

    assert metadata["package_sha256"] == "d" * 64
    assert metadata["manifest_sha256"]
