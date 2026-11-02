from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages/contracts"))
sys.path.insert(0, str(ROOT / "services/api"))

from netsec_control_plane.runner_helpers import _synthetic_finding  # noqa: E402
from netsec_control_plane.agent_worker_runner import (  # noqa: E402
    _TaskToolRuntime,
)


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


def test_worker_resource_read_sends_plain_and_netsec_artifact_paths_to_control_plane() -> None:
    class Client:
        def __init__(self) -> None:
            self.calls: list[tuple[str, dict]] = []

        def post_json(self, path: str, payload: dict) -> dict:
            self.calls.append((path, payload))
            return {
                "status": "ok",
                "uri": payload["uri"],
                "resolved_uri": "artifacts/runs/aw-host_pentest-1/evidence/x.txt",
                "text": "proof",
            }

    client = Client()
    runtime = type(
        "Runtime",
        (),
        {
            "client": client,
            "config": type(
                "Config",
                (),
                {
                    "engagement_id": "eng-resource",
                    "actor_id": "unit-test",
                },
            )(),
            "task": {"host_run_id": "host-run-current"},
            "session": type(
                "Session",
                (),
                {"record_event": lambda *_args, **_kwargs: None},
            )(),
        },
    )()
    for uri in (
        "artifacts/runs/aw-host_pentest-1/evidence/x.txt",
        "netsec://artifacts/runs/aw-host_pentest-1/evidence/x.txt",
    ):
        response = _TaskToolRuntime._read_control_plane_resource(
            runtime,
            {"uri": uri, "reason": "inspect evidence"},
        )
        assert response is not None
        assert response["status"] == "ok"

    assert len(client.calls) == 2
    assert all(
        path.endswith("/resources:read")
        for path, _payload in client.calls
    )
