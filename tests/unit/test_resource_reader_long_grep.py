from __future__ import annotations

from types import SimpleNamespace

from netsec_control_plane.resource_reader import (
    ResourceReferenceIndex,
    build_resource_reference_index,
    _index_event_payload,
    _grep_text,
    _read_grep,
    _read_virtual_resource,
)
from netsec_v2_contracts import (
    AgentEvent,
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


def test_host_target_checkpoint_evidence_enters_the_resource_index(tmp_path) -> None:
    event = AgentEvent(
        event_id="evt-host-target",
        engagement_id="eng-1",
        event_type="host.agent_turn.completed",
        actor="host_target_agent",
        run_id="run-1",
        payload={
            "state": {
                "engagement_id": "eng-1",
                "host_run_id": "run-1",
                "target": "http://target.test/",
                "target_state": {"asset_id": "asset-1"},
                "evidence_index": {
                    "ev-host-1": {
                        "evidence_id": "ev-host-1",
                        "artifact_uri": "artifacts/runs/probe.txt",
                        "artifact_hash": "sha256:abc",
                        "observed_at": "2026-11-02T18:07:24Z",
                    }
                },
            }
        },
    )
    index = ResourceReferenceIndex()

    _index_event_payload(
        event,
        index=index,
        workspace_root=tmp_path,
    )

    assert index.evidence_by_id["ev-host-1"].artifact_uri == "artifacts/runs/probe.txt"
    assert index.evidence_by_id["ev-host-1"].target_binding.run_id == "run-1"


def test_evidence_resource_returns_the_referenced_artifact_bytes(tmp_path) -> None:
    artifact = tmp_path / "artifacts" / "runs" / "probe.txt"
    artifact.parent.mkdir(parents=True)
    artifact.write_text("target-bound proof marker\n", encoding="utf-8")
    event = AgentEvent(
        event_id="evt-host-target",
        engagement_id="eng-1",
        event_type="host.agent_turn.completed",
        actor="host_target_agent",
        run_id="run-1",
        payload={
            "state": {
                "engagement_id": "eng-1",
                "host_run_id": "run-1",
                "target": "http://target.test/",
                "evidence_index": {
                    "ev-host-1": {
                        "evidence_id": "ev-host-1",
                        "artifact_uri": "artifacts/runs/probe.txt",
                        "artifact_hash": "sha256:abc",
                        "observed_at": "2026-11-02T18:07:24Z",
                    }
                },
            }
        },
    )
    index = ResourceReferenceIndex()
    _index_event_payload(event, index=index, workspace_root=tmp_path)

    response = _read_virtual_resource(
        _request("netsec://evidence/ev-host-1").model_copy(
            update={"mode": ToolResourceReadMode.FULL}
        ),
        index,
        store=object(),
        engagement_id="eng-1",
        events=(event,),
        workspace_root=tmp_path,
    )

    assert response is not None
    assert response.status == "ok"
    assert response.text == "target-bound proof marker"
    assert response.evidence_refs == ("ev-host-1",)


def test_target_state_table_seeds_evidence_even_when_events_omit_full_state(
    tmp_path,
) -> None:
    event = AgentEvent(
        event_id="evt-minimal",
        engagement_id="eng-1",
        event_type="host.agent_turn.completed",
        actor="host_target_agent",
        run_id="run-1",
        payload={"transition": "agent_turn", "turn_index": 3},
    )
    target_state = {
        "engagement_id": "eng-1",
        "mission_id": "mission-1",
        "host_run_id": "run-1",
        "target": "http://target.test/",
        "evidence_index": {
            "ev-host-1": {
                "evidence_id": "ev-host-1",
                "artifact_uri": "artifacts/runs/probe.txt",
                "artifact_hash": "sha256:abc",
                "observed_at": "2026-11-02T18:07:24Z",
            }
        },
    }
    store = SimpleNamespace(
        list_events=lambda _engagement_id: (event,),
        get_web_assessment=lambda _engagement_id: None,
        list_host_runs=lambda _engagement_id: (
            SimpleNamespace(
                run_id="run-1",
                handoff=SimpleNamespace(evidence_refs=()),
                log_artifact_uri="",
            ),
        ),
        get_host_target_state=lambda _engagement_id, _run_id: target_state,
    )

    index = build_resource_reference_index(
        store,
        "eng-1",
        workspace_root=tmp_path,
    )

    assert index.evidence_by_id["ev-host-1"].artifact_uri == "artifacts/runs/probe.txt"
