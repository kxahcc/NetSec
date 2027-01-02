from __future__ import annotations

import sys
import os
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime.artifacts import ArtifactStore  # noqa: E402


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


def test_read_only_artifact_store_reads_without_creating_or_writing(
    tmp_path: Path,
) -> None:
    writable = ArtifactStore(tmp_path / "artifacts")
    artifact = writable.write(
        b"read-only fixture",
        media_type="text/plain",
        summary="fixture",
    )
    reader = ArtifactStore(tmp_path / "artifacts", read_only=True)
    assert reader.read(artifact) == b"read-only fixture"
    with pytest.raises(IOError, match="read-only"):
        reader.write(
            b"must not write",
            media_type="text/plain",
            summary="disabled",
        )

    ArtifactStore(tmp_path / "missing", read_only=True)
    assert not (tmp_path / "missing").exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows MAX_PATH regression")
def test_artifact_store_handles_windows_paths_longer_than_max_path(
    tmp_path: Path,
) -> None:
    root = tmp_path.joinpath(*(("segment-" + "a" * 54 + str(index)) for index in range(3)))
    store = ArtifactStore(root)
    content = b"long-path durable artifact"

    artifact = store.write(
        content,
        media_type="text/plain",
        summary="long path readback",
    )

    assert len(str(store.root / artifact.sha256)) > 260
    assert store.read(artifact) == content
