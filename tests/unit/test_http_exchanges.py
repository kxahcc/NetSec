from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "web-intel-agent"))
sys.path.insert(0, str(ROOT / "services" / "skill-service"))
sys.path.insert(0, str(ROOT / "services" / "knowledge-service"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_v2_contracts import ToolArtifactReference, ToolResultEnvelope  # noqa: E402

from netsec_control_plane.http_exchanges import (  # noqa: E402
    HttpExchangeStore,
    exchange_from_envelope,
)


def _envelope(tool_id: str, *, url: str = "", method: str = "GET") -> ToolResultEnvelope:
    return ToolResultEnvelope(
        envelope_id=f"env-{tool_id}",
        tool_id=tool_id,
        status="success",
        request_arguments={"url": url, "method": method},
        command=("curl", "-s", url),
        summary="200 OK",
        observed_at=datetime.now(timezone.utc),
    )


def test_http_exchange_projects_curl_probe() -> None:
    envelope = _envelope("curl_http_probe", url="https://www.example.com/login")
    exchange = exchange_from_envelope(
        envelope,
        engagement_id="eng-1",
        task_id="task.web",
        worker_kind="web_surface",
    )
    assert exchange is not None
    assert exchange.tool_id == "curl_http_probe"
    assert exchange.url == "https://www.example.com/login"
    assert exchange.method == "GET"
    assert exchange.worker_kind == "web_surface"


def test_http_exchange_extracts_pydantic_artifact_refs() -> None:
    envelope = _envelope("curl_http_probe", url="https://www.example.com/")
    envelope = envelope.model_copy(
        update={
            "artifact_refs": (
                ToolArtifactReference(artifact_uri="artifacts/runs/x/000001.stdout.json"),
            )
        }
    )
    exchange = exchange_from_envelope(
        envelope,
        engagement_id="eng-1",
        task_id="task.web",
        worker_kind="web_surface",
    )
    assert exchange is not None
    assert exchange.artifact_uris == ("artifacts/runs/x/000001.stdout.json",)


def test_non_http_tools_are_not_projected() -> None:
    envelope = _envelope("resource_read")
    exchange = exchange_from_envelope(
        envelope,
        engagement_id="eng-1",
        task_id="task.web",
        worker_kind="web_surface",
    )
    assert exchange is None


def test_http_exchange_store_is_bounded_and_newest_first() -> None:
    store = HttpExchangeStore()
    for index in range(305):
        store.record(
            exchange_from_envelope(
                _envelope("curl_http_probe", url=f"https://example.com/{index}"),
                engagement_id="eng-1",
                task_id="task.web",
                worker_kind="web_surface",
            )
        )
    rows = store.list("eng-1", limit=300)
    assert len(rows) == 300
    assert rows[0].url == "https://example.com/304"
    assert rows[-1].url == "https://example.com/5"
