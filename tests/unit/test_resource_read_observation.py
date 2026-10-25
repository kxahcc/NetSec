from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages/contracts"))
sys.path.insert(0, str(ROOT / "services/api"))

from netsec_control_plane.runner_helpers import _synthetic_finding  # noqa: E402


def test_resource_read_observation_exposes_the_read_text_not_a_wrapper() -> None:
    finding = _synthetic_finding(
        tool_id="resource_read",
        status="success",
        summary="read artifact",
        payload={
            "uri": "runtime/evidence/httpx.json",
            "mime_type": "application/json",
            "status": "ok",
            "artifact_hash": "sha256:test",
            "truncated": False,
            "text": "{\"status_code\":302,\"webserver\":\"Apache/2.4.25\"}",
        },
    )

    assert finding["type"] == "resource_read_result"
    assert finding["status"] == "ok"
    assert finding["artifact_hash"] == "sha256:test"
    assert finding["resource"]["uri"] == "runtime/evidence/httpx.json"
    assert finding["resource"]["text"] == "{\"status_code\":302,\"webserver\":\"Apache/2.4.25\"}"
    assert "resource_read_result" not in finding["resource"]["text"]


def test_resource_read_json_value_renders_directly() -> None:
    finding = _synthetic_finding(
        tool_id="resource_read",
        status="success",
        summary="read artifact",
        payload={
            "uri": "netsec://current-context",
            "status": "ok",
            "json_value": {"status_code": 302},
        },
    )

    assert json.loads(finding["resource"]["text"]) == {"status_code": 302}
