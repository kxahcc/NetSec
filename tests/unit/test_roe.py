from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from agent.core.tool_registry import ToolRegistry  # noqa: E402
from netsec_legacy_v2_runtime.runner_tool_mixins import _GovernanceToolMixin  # noqa: E402
from netsec_control_plane.roe import (  # noqa: E402
    RoECreateRequest,
    RoEStore,
)


def test_no_roe_defaults_to_conservative(tmp_path: Path) -> None:
    store = RoEStore(tmp_path / "roe.json")
    allowed = store.check("eng-1", "curl_http_probe", {"url": "https://app.example.test/"})
    assert allowed.allowed is True
    denied = store.check(
        "eng-1",
        "local_file_write_artifact",
        {"path": "artifacts/x/poc.py"},
    )
    assert denied.allowed is False
    assert any("destructive_max=1" in reason for reason in denied.reasons)


def test_roe_upsert_replaces_active_and_enforces_scope(tmp_path: Path) -> None:
    store = RoEStore(tmp_path / "roe.json")
    store.upsert(
        "eng-1",
        RoECreateRequest(
            scope_roots=("app.example.test",),
            allowed_methods=("GET", "POST"),
            destructive_max_score=3,
            allow_canary=True,
            actor_id="operator",
        ),
    )
    updated = store.upsert(
        "eng-1",
        RoECreateRequest(
            scope_roots=("app.example.test",),
            allowed_methods=("GET",),
            destructive_max_score=1,
            allow_canary=False,
            actor_id="operator",
        ),
    )
    active = store.get_active("eng-1")
    assert active is not None and active.allowed_methods == ("GET",)
    assert active.destructive_max_score == 1
    assert active.allow_canary is False
    assert active.roe_id == updated.roe_id

    allowed = store.check(
        "eng-1",
        "curl_http_probe",
        {"url": "https://app.example.test/x", "method": "GET"},
    )
    assert allowed.allowed is True

    out_of_scope = store.check(
        "eng-1",
        "curl_http_probe",
        {"url": "https://evil.test/x", "method": "GET"},
    )
    assert out_of_scope.allowed is False
    assert "url_outside_roe_scope" in out_of_scope.reasons

    bad_method = store.check(
        "eng-1",
        "http_replay",
        {"url": "https://app.example.test/x", "method": "POST"},
    )
    assert bad_method.allowed is False
    assert any("method=POST" in reason for reason in bad_method.reasons)

    too_destructive = store.check(
        "eng-1",
        "kali_bash_exec",
        {"command": "echo hi"},
    )
    assert too_destructive.allowed is False
    assert any("destructive_score=3" in reason for reason in too_destructive.reasons)


def test_roe_expire_and_canary_flag(tmp_path: Path) -> None:
    store = RoEStore(tmp_path / "roe.json")
    roe = store.upsert(
        "eng-1",
        RoECreateRequest(
            scope_roots=("app.example.test",),
            destructive_max_score=2,
            allow_canary=False,
        ),
    )
    denied = store.check(
        "eng-1",
        "poc_contract_create",
        {"title": "x", "canary_id": "canary-1"},
    )
    assert denied.allowed is False
    assert "canary_testing_not_allowed" in denied.reasons

    expired = store.expire("eng-1", roe.roe_id, actor_id="operator")
    assert expired is not None and expired.status == "expired"
    assert store.get_active("eng-1") is None


def test_governance_tools_registered_in_registry() -> None:
    registry = ToolRegistry.from_file(
        Path(__file__).resolve().parents[2] / "configs" / "shared" / "tool-registry.yaml"
    )
    for tool_id in (
        "action_classify",
        "action_register",
        "action_mark_executed",
        "action_rollback",
        "roe_check",
    ):
        tool = registry.get(tool_id)
        assert tool is not None, tool_id
        assert tool.input_schema is not None, tool_id


def test_governance_tool_rejects_schema_mismatch_as_a_repairable_observation() -> None:
    class Runner(_GovernanceToolMixin):
        def __init__(self) -> None:
            self.synthetic: list[dict[str, object]] = []

        def _synthetic_result(self, **kwargs: object) -> object:
            self.synthetic.append(dict(kwargs))
            return kwargs

    runner = Runner()
    result = runner._call_governance_tool(
        "roe_check",
        {"category": "csrf", "component": "dvwa"},
    )

    assert result["status"] == "invalid_arguments"
    stdout = result["stdout"]
    assert isinstance(stdout, dict)
    assert stdout["error"] == "missing_required_arguments"
    assert stdout["missing"] == ["tool_id"]
    assert stdout["received_keys"] == ["category", "component"]
