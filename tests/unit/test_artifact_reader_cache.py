from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane import artifact_reader  # noqa: E402


def test_artifact_reader_cache_is_bounded(tmp_path: Path, monkeypatch) -> None:
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    for index in range(280):
        (artifacts / f"{index}.stdout.txt").write_text(
            f"evidence-{index}",
            encoding="utf-8",
        )

    artifact_reader._ARTIFACT_CACHE.clear()
    artifact_reader._ARTIFACT_CACHE_CHARS = 0
    monkeypatch.chdir(tmp_path)

    for index in range(280):
        assert artifact_reader.artifact_stdout(
            f"artifacts/{index}.stdout.txt"
        ) == f"evidence-{index}"

    assert len(artifact_reader._ARTIFACT_CACHE) <= (
        artifact_reader._ARTIFACT_CACHE_LIMIT
    )
    assert artifact_reader._ARTIFACT_CACHE_CHARS <= (
        artifact_reader._ARTIFACT_CACHE_CHAR_LIMIT
    )
