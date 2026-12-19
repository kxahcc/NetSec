from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.action_governance import (  # noqa: E402
    ActionGovernanceStore,
    ActionRegisterRequest,
    classify_action,
)


def test_classify_read_and_scan_actions() -> None:
    assert classify_action("resource_read").destructive_score == 0
    assert classify_action("resource_read").requires_gate is False
    assert classify_action("nmap_scan").destructive_score == 1
    assert classify_action("curl_http_probe").destructive_score == 1


def test_classify_probe_write_and_destructive() -> None:
    assert classify_action("sqlmap_safe_probe").destructive_score == 2
    write = classify_action(
        "local_file_write_artifact",
        {"path": "artifacts/runs/x/poc.py", "content": "print(1)"},
    )
    assert write.destructive_score == 3
    assert write.requires_gate is True
    assert "artifacts/runs/x/poc.py" in write.compensation_hint

    destructive = classify_action(
        "kali_bash_exec",
        {"command": "rm -rf /tmp/evidence && echo done"},
    )
    assert destructive.destructive_score == 4
    assert destructive.category == "persist"
    assert destructive.requires_gate is True


def test_classify_http_replay_post_escalates() -> None:
    replay = classify_action("http_replay", {"method": "POST", "url": "https://app.test/x"})
    assert replay.destructive_score >= 2
    assert classify_action("http_replay", {"method": "GET"}).destructive_score == 1


def test_action_governance_store_roundtrip(tmp_path: Path) -> None:
    store = ActionGovernanceStore(tmp_path / "actions.json")
    action = store.register(
        "eng-1",
        ActionRegisterRequest(
            tool_id="local_file_write_artifact",
            summary="write PoC script",
            arguments={"path": "artifacts/runs/x/poc.py"},
        ),
    )
    assert action.status == "registered"
    assert action.destructive_score == 3
    assert action.requires_gate is True
    assert store.get("eng-1", action.action_id) is not None
    assert len(store.list("eng-1")) == 1

    executed = store.mark_executed("eng-1", action.action_id)
    assert executed is not None and executed.status == "executed"
    assert executed.executed_at is not None

    rolled = store.mark_rolled_back("eng-1", action.action_id, note="removed poc.py")
    assert rolled is not None and rolled.status == "rolled_back"
    assert rolled.rollback_note == "removed poc.py"
    assert store.mark_executed("eng-1", "missing") is None
