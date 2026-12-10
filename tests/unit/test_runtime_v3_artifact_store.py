from __future__ import annotations

import sys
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
