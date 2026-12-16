from __future__ import annotations

import sys
import os
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3.artifacts import ArtifactStore  # noqa: E402


def test_artifact_store_is_content_addressed_and_readable(tmp_path: Path) -> None:
    store = ArtifactStore(tmp_path / "artifacts")
    content = b"untrusted target output\n"

    first = store.write(content, media_type="text/plain", summary="target response")
    second = store.write(content, media_type="text/plain", summary="duplicate")

    assert first.artifact_id == second.artifact_id
    assert first.uri == second.uri
    assert first.sha256 == second.sha256
    assert first.sha256
    assert first.size == len(content)
    assert first.uri.startswith("artifact://")
    assert store.read(first) == content


def test_artifact_store_rejects_unsafe_reference(tmp_path: Path) -> None:
    store = ArtifactStore(tmp_path / "artifacts")
    artifact = store.write(b"safe", media_type="text/plain", summary="safe")
    unsafe = artifact.model_copy(update={"uri": "artifact://../../escape"})

    try:
        store.read(unsafe)
    except ValueError as exc:
        assert "unsafe" in str(exc).casefold()
    else:
        raise AssertionError("unsafe artifact URI was accepted")


def test_artifact_store_fsyncs_and_verifies_before_returning(
    tmp_path: Path,
    monkeypatch,
) -> None:
    calls: list[int] = []

    def fsync(fd: int) -> None:
        calls.append(fd)

    monkeypatch.setattr(os, "fsync", fsync)
    artifact = ArtifactStore(tmp_path / "artifacts").write(
        b"durable",
        media_type="text/plain",
        summary="durable artifact",
    )

    assert calls
    assert artifact.sha256


def test_artifact_store_rejects_tampering_on_read(tmp_path: Path) -> None:
    store = ArtifactStore(tmp_path / "artifacts")
    artifact = store.write(
        b"immutable evidence",
        media_type="text/plain",
        summary="evidence",
    )
    path = store.root / artifact.sha256
    path.write_bytes(b"tampered evidence")

    try:
        store.read(artifact)
    except ValueError as exc:
        assert "integrity" in str(exc).casefold()
    else:
        raise AssertionError("tampered artifact content was accepted")
