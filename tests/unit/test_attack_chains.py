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

from netsec_v2_contracts import AttackPath, AttackPathStep  # noqa: E402

from netsec_control_plane.attack_chains import (  # noqa: E402
    AttackChainAdvanceRequest,
    advance_attack_chain,
    build_attack_chains_from_events,
    chain_from_path,
    materialize_attack_chains,
)
from netsec_control_plane.store import WebAssessmentRecord  # noqa: E402


def _cross_host_path() -> AttackPath:
    return AttackPath(
        path_id="path-1",
        title="SSRF pivot to internal admin",
        rationale="www.example.com SSRF reaches 10.0.0.5:80 admin panel",
        confidence=0.7,
        priority="high",
        asset_ids=("asset_www", "asset_internal"),
        chain=(
            AttackPathStep(order=1, kind="channel", value="https://www.example.com/fetch?url=", asset_id="asset_www", detail="SSRF channel"),
            AttackPathStep(order=2, kind="service", value="http://10.0.0.5:80/admin", asset_id="asset_internal", detail="internal admin service"),
            AttackPathStep(order=3, kind="impact", value="admin session takeover", asset_id="asset_internal", detail="impact hypothesis"),
        ),
    )


class _FakeStore:
    def __init__(self, assessment: WebAssessmentRecord | None) -> None:
        self._assessment = assessment
        self.events: list = []

    def get_web_assessment(self, engagement_id: str) -> WebAssessmentRecord | None:
        return self._assessment

    def list_events(self, engagement_id: str) -> tuple:
        return tuple(self.events)

    def append_event(
        self,
        engagement_id: str,
        event_type: str,
        actor: str,
        *,
        run_id: str | None = None,
        mission_id: str | None = None,
        conversation_id: str | None = None,
        graph_run_id: str | None = None,
        payload: dict | None = None,
        evidence_refs: tuple = (),
    ):
        from netsec_v2_contracts import AgentEvent

        event = AgentEvent(
            event_id=f"ev-{len(self.events) + 1}",
            engagement_id=engagement_id,
            event_type=event_type,
            actor=actor,
            run_id=run_id,
            payload=payload or {},
            created_at=datetime.now(timezone.utc),
        )
        self.events.append(event)
        return event


def test_chain_from_path_only_for_cross_host_paths() -> None:
    chain = chain_from_path(engagement_id="eng-1", path=_cross_host_path())
    assert len(chain.steps) == 3
    assert chain.steps[0].status == "current"
    assert chain.steps[1].status == "pending"
    assert chain.current_step_id == chain.steps[0].step_id
    assert chain.status == "created"


def test_advance_requires_current_step_and_promotes_next() -> None:
    store = _FakeStore(None)
    chain = chain_from_path(engagement_id="eng-1", path=_cross_host_path())
    store.events.append(
        store.append_event(
            "eng-1",
            "attack_chain.created",
            "test",
            payload={"chain": chain.model_dump(mode="json")},
        )
    )

    wrong = AttackChainAdvanceRequest(step_id=chain.steps[2].step_id, actor_id="test")
    try:
        advance_attack_chain(store, "eng-1", chain.chain_id, wrong)
        raise AssertionError("expected step-order rejection")
    except ValueError as exc:
        assert "not" in str(exc)

    advanced, events = advance_attack_chain(
        store,
        "eng-1",
        chain.chain_id,
        AttackChainAdvanceRequest(
            step_id=chain.steps[0].step_id,
            status="validated",
            evidence_refs=("ev-ssrf-callback",),
            actor_id="test",
        ),
    )
    assert advanced.current_step_id == chain.steps[1].step_id
    assert advanced.steps[0].status == "validated"
    assert advanced.steps[1].status == "current"
    assert "ev-ssrf-callback" in advanced.evidence_refs

    completed, events = advance_attack_chain(
        store,
        "eng-1",
        chain.chain_id,
        AttackChainAdvanceRequest(step_id=chain.steps[1].step_id, actor_id="test"),
    )
    assert completed.current_step_id == chain.steps[2].step_id
    completed2, _ = advance_attack_chain(
        store,
        "eng-1",
        chain.chain_id,
        AttackChainAdvanceRequest(step_id=chain.steps[2].step_id, actor_id="test"),
    )
    assert completed2.status == "completed"
    assert any(event.event_type == "attack_chain.completed" for event in store.events)


def test_materialize_is_idempotent_and_skips_single_host_paths() -> None:
    single = AttackPath(
        path_id="path-single",
        title="single host",
        asset_ids=("asset_a",),
        chain=(AttackPathStep(order=1, kind="service", value="x"),),
    )
    store = _FakeStore(
        WebAssessmentRecord(
            engagement_id="eng-1",
            attack_paths=(_cross_host_path(), single),
        )
    )
    first = materialize_attack_chains(store, "eng-1", actor_id="test")
    second = materialize_attack_chains(store, "eng-1", actor_id="test")
    assert len(first) == 1
    assert len(second) == 0
    chains = build_attack_chains_from_events(
        engagement_id="eng-1",
        events=store.list_events("eng-1"),
    )
    assert len(chains) == 1
    assert chains[0].path_id == "path-1"


def test_agent_runner_dispatches_attack_chain_tools_via_nested_tool_call() -> None:
    from netsec_legacy_v2_runtime.agent_worker_runner import (
        AgentWorkerRunnerConfig,
        _TaskToolRuntime,
    )

    class _FakeClient:
        def __init__(self) -> None:
            self.posts: list[tuple[str, dict[str, object]]] = []
            self.gets: list[str] = []

        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            self.posts.append((path, payload))
            return {"chain": {"chain_id": "chain-1", "steps": []}}

        def get_json(self, path: str) -> dict[str, object]:
            self.gets.append(path)
            return {"chains": []}

    client = _FakeClient()
    runtime = _TaskToolRuntime(
        client=client,
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://control-plane.test",
            engagement_id="eng-test",
            actor_id="test",
        ),
        task={
            "task_id": "task.web",
            "metadata": {},
            "agent_role": "web_asset_intelligence",
            "worker_kind": "web_surface",
        },
        envelope={"risk_mode": "safe_mode"},
    )

    runtime._call_tool_runtime(
        "tool_call",
        {
            "tool_id": "attack_chain_view",
            "arguments": {"reason": "review the current authorized chain"},
        },
    )
    assert client.gets[0].endswith("/attack-chains")

    runtime._call_tool_runtime(
        "tool_call",
        {
            "tool_id": "attack_chain_advance",
            "arguments": {
                "reason": "record the validated chain step",
                "chain_id": "chain-1",
                "step_id": "step-1",
                "status": "validated",
            },
        },
    )
    assert client.posts[0][0].endswith("/attack-chains/chain-1:advance-step")
