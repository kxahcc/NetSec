"""Knowledge retrievals must be counted whatever envelope shape they arrive in.

r11 made 4 knowledge searches whose tool summaries said "3/4/3 cited hit(s)"
while every journal event recorded 0 hits and no source ids, because only the
``stdout.result.hits`` shape was read.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_legacy_v2_runtime.runner_helpers import _knowledge_tool_usage_metadata  # noqa: E402


def _hits(*source_ids: str) -> list[dict]:
    return [{"source": {"source_id": source_id}} for source_id in source_ids]


def test_result_body_at_top_level_is_counted() -> None:
    payload = {"result": {"hits": _hits("kb-1", "kb-2")}, "information_source": "knowledge"}
    metadata = _knowledge_tool_usage_metadata("knowledge_search", payload)
    assert metadata["knowledge_hit_count"] == 2
    assert metadata["knowledge_source_ids"] == ["kb-1", "kb-2"]


def test_stdout_as_json_string_is_counted() -> None:
    body = {"result": {"hits": _hits("kb-3")}}
    payload = {"stdout": json.dumps(body)}
    metadata = _knowledge_tool_usage_metadata("knowledge_search", payload)
    assert metadata["knowledge_hit_count"] == 1
    assert metadata["knowledge_source_ids"] == ["kb-3"]


def test_summary_is_the_last_resort() -> None:
    payload = {"summary": "Knowledge search returned 3 cited hit(s). Results were truncated."}
    metadata = _knowledge_tool_usage_metadata("knowledge_search", payload)
    assert metadata["knowledge_hit_count"] == 3


def test_non_knowledge_tool_is_ignored() -> None:
    assert _knowledge_tool_usage_metadata("curl_http_probe", {"result": {"hits": _hits("x")}}) == {}
