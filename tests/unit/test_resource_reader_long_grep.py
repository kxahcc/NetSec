from __future__ import annotations

from netsec_control_plane.resource_reader import (
    _grep_text,
    _read_grep,
)
from netsec_v2_contracts import (
    ToolResourceReadMode,
    ToolResourceReadRequest,
)


def _request(uri: str) -> ToolResourceReadRequest:
    return ToolResourceReadRequest(
        uri=uri,
        mode=ToolResourceReadMode.GREP,
        query="needle",
        max_chars=8_000,
    )


def test_file_grep_clips_a_single_long_matching_line(tmp_path) -> None:
    path = tmp_path / "long-grep.txt"
    path.write_text(
        "prefix needle " + ("x" * 9_000) + "\n",
        encoding="utf-8",
    )

    response = _read_grep(path, _request(str(path)))

    assert response.status == "ok"
    assert len(response.matches) == 1
    assert len(response.matches[0].text) <= 4_000
    assert any("clipped at 4000 characters" in item for item in response.warnings)


def test_virtual_resource_grep_clips_a_single_long_matching_line() -> None:
    response = _grep_text(
        "prefix needle " + ("y" * 9_000) + "\n",
        _request("netsec://current-context"),
    )

    assert response.status == "ok"
    assert len(response.matches) == 1
    assert len(response.matches[0].text) <= 4_000
    assert any("clipped at 4000 characters" in item for item in response.warnings)
