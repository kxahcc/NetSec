from __future__ import annotations

import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))

from netsec_v2_contracts import (  # noqa: E402
    AgentActionCandidate,
    AgentActionCandidateStatus,
    AgentActionRisk,
    Asset,
    AssetAssessmentPackage,
    AssetStatus,
    AssetType,
    ContractViolation,
    HostRunRecord,
    HostRunStatus,
    LayeredQuotas,
    PentestHandoff,
    PentestTarget,
    RiskMode,
    RunIsolation,
    ScopePolicySnapshot,
    ToolArtifactReference,
    ToolResourceReadMode,
    ToolResourceReadRequest,
    ToolResultEnvelope,
    ToolResultFreshness,
    contract_json_schemas,
    require_asset_approved,
    require_handoff_target_approved,
    require_quota_available,
    require_stage1_action_allowed,
)
from netsec_v2_contracts.class_names import canonical_class_name  # noqa: E402


def test_cross_site_scripting_aliases_share_one_judge_identity() -> None:
    assert canonical_class_name("cross_site_scripting") == "xss"
    assert canonical_class_name("stored_xss") == "xss"
    assert canonical_class_name("xsrf") == "csrf"
    assert canonical_class_name("exposure_of_sensitive_information") == "info_disclosure"
    assert canonical_class_name("sensitive_information_disclosure") == "info_disclosure"
    assert canonical_class_name("exposed_config") == "info_disclosure"
    assert canonical_class_name("exposure") == "info_disclosure"
    assert canonical_class_name("insufficient_session_entropy") == "weak_session"
    assert canonical_class_name("insecure_session_cookie") == "weak_session"
    assert canonical_class_name("session_cookie") == "weak_session"


def scope() -> ScopePolicySnapshot:
    return ScopePolicySnapshot(
        snapshot_id="scope-1",
        engagement_id="eng-1",
        allowed_roots=("example.test",),
    )


def approved_asset() -> Asset:
    return Asset(
        asset_id="asset-1",
        asset_type=AssetType.SUBDOMAIN,
        value="www.example.test",
        status=AssetStatus.APPROVED,
        scope_snapshot_id="scope-1",
    )


def test_candidate_asset_cannot_be_actively_probed() -> None:
    asset = Asset(asset_id="asset-1", asset_type=AssetType.SUBDOMAIN, value="www.example.test")

    with pytest.raises(ContractViolation):
        require_asset_approved(asset)


def test_approved_asset_requires_scope_snapshot_id() -> None:
    with pytest.raises(ValidationError):
        Asset(
            asset_id="asset-1",
            asset_type=AssetType.SUBDOMAIN,
            value="www.example.test",
            status=AssetStatus.APPROVED,
        )


def test_quota_enforcement_blocks_over_limit_actions() -> None:
    quotas = LayeredQuotas(http_probe=2)

    require_quota_available(quotas, "http_probe", requested=2)
    with pytest.raises(ContractViolation):
        require_quota_available(quotas, "http_probe", requested=3)


def test_stage1_action_guard_blocks_rce_and_impact() -> None:
    require_stage1_action_allowed("http_probe")

    with pytest.raises(ContractViolation):
        require_stage1_action_allowed("metasploit_exploit")
    with pytest.raises(ContractViolation):
        require_stage1_action_allowed("l5-impact")


def test_asset_assessment_package_only_accepts_approved_assets() -> None:
    candidate = Asset(asset_id="asset-2", asset_type=AssetType.SUBDOMAIN, value="dev.example.test")

    with pytest.raises(ValidationError):
        AssetAssessmentPackage(
            package_id="pkg-1",
            engagement_id="eng-1",
            scope_snapshot_id="scope-1",
            approved_assets=(candidate,),
        )


def test_handoff_requires_approved_target_and_serial_high_risk_actions() -> None:
    handoff = PentestHandoff(
        handoff_id="handoff-1",
        source_package_id="pkg-1",
        target=PentestTarget(asset_id="asset-1", host="www.example.test", port=443),
        approved_asset_ids=("asset-1",),
        scope_snapshot=scope(),
        risk_mode=RiskMode.MANUAL_REVIEW,
        run_isolation=RunIsolation(
            run_namespace="run-asset-1",
            evidence_namespace="evidence-asset-1",
            approval_queue_id="approval-asset-1",
        ),
    )

    require_handoff_target_approved(handoff)

    with pytest.raises(ValidationError):
        PentestHandoff(
            handoff_id="handoff-2",
            source_package_id="pkg-1",
            target=PentestTarget(asset_id="asset-2", host="dev.example.test", port=443),
            approved_asset_ids=("asset-1",),
            scope_snapshot=scope(),
            run_isolation=RunIsolation(
                run_namespace="run-asset-2",
                evidence_namespace="evidence-asset-2",
                approval_queue_id="approval-asset-2",
            ),
        )

    with pytest.raises(ValidationError):
        RunIsolation(
            run_namespace="run-asset-1",
            evidence_namespace="evidence-asset-1",
            approval_queue_id="approval-asset-1",
            max_parallel_high_risk_actions=2,
        )


def test_host_run_record_binds_to_handoff_and_uses_v2_graph_backend() -> None:
    handoff = PentestHandoff(
        handoff_id="handoff-1",
        source_package_id="pkg-1",
        target=PentestTarget(asset_id="asset-1", host="www.example.test", port=443),
        approved_asset_ids=("asset-1",),
        scope_snapshot=scope(),
        run_isolation=RunIsolation(
            run_namespace="host-asset-1",
            evidence_namespace="evidence-asset-1",
            approval_queue_id="approval-asset-1",
        ),
    )
    record = HostRunRecord(
        run_id="host-asset-1",
        engagement_id="eng-1",
        handoff=handoff,
    )
    resumed = HostRunRecord(
        run_id="host-asset-1",
        engagement_id="eng-1",
        handoff=handoff,
        resume_checkpoint_id="checkpoint-0001",
    )

    assert record.status is HostRunStatus.PREPARED
    assert record.execution_backend == "langgraph_agent_worker"
    assert record.graph_entrypoint == "host_context_bootstrap"
    assert resumed.status is HostRunStatus.PREPARED
    assert resumed.resume_checkpoint_id == "checkpoint-0001"

    with pytest.raises(ValidationError):
        HostRunRecord(
            run_id="host-asset-1",
            engagement_id="eng-1",
            handoff=handoff,
            invocation_command=("python", "-m", "agent", "present"),
        )


def test_agent_action_candidate_preserves_user_gate_boundaries() -> None:
    candidate = AgentActionCandidate(
        action_id="agent-action-1",
        engagement_id="eng-1",
        agent_role="web_asset_intelligence",
        action_type="install_or_configure_kali_tool",
        title="Install missing tool",
        status=AgentActionCandidateStatus.AWAITING_USER,
        risk=AgentActionRisk.LOCAL_ENVIRONMENT,
        requires_user_confirmation=True,
        auto_retry_eligible=False,
        operator_action="Install the missing tool and rerun readiness.",
        agent_instruction="Wait for operator confirmation before retrying.",
    )

    assert candidate.status is AgentActionCandidateStatus.AWAITING_USER

    with pytest.raises(ValidationError):
        AgentActionCandidate(
            action_id="agent-action-2",
            engagement_id="eng-1",
            agent_role="web_asset_intelligence",
            action_type="unsafe_mix",
            title="Invalid mixed gate",
            status=AgentActionCandidateStatus.READY_FOR_RETRY,
            requires_user_confirmation=True,
            auto_retry_eligible=True,
            operator_action="Approve and retry.",
            agent_instruction="Retry immediately.",
        )

    approved = AgentActionCandidate(
        action_id="agent-action-3",
        engagement_id="eng-1",
        agent_role="web_asset_intelligence",
        action_type="install_or_configure_kali_tool",
        title="Approved retry",
        status=AgentActionCandidateStatus.READY_FOR_RETRY,
        risk=AgentActionRisk.LOCAL_ENVIRONMENT,
        requires_user_confirmation=True,
        auto_retry_eligible=True,
        approved_by="operator",
        approved_at=candidate.created_at,
        operator_action="Tool installation was confirmed.",
        agent_instruction="Retry the same approved assets.",
    )

    assert approved.auto_retry_eligible is True


def test_tool_result_envelope_requires_lifecycle_reason_when_stale() -> None:
    artifact = ToolArtifactReference(
        artifact_uri="runtime/evidence/web-surface/run/httpx.json",
        artifact_hash="sha256:abc",
        artifact_kind="structured_json",
        mime_type="application/json",
        byte_count=12,
        read_modes=("head", "jsonpath"),
    )
    envelope = ToolResultEnvelope(
        envelope_id="toolenv-1",
        tool_id="httpx",
        tool_family="web_surface_probe",
        status="success",
        summary="httpx observed an HTTP service",
        artifact_refs=(artifact,),
    )

    assert envelope.freshness is ToolResultFreshness.FRESH
    assert envelope.context_policy.raw_body_in_prompt is False

    with pytest.raises(ValidationError):
        ToolResultEnvelope(
            envelope_id="toolenv-2",
            tool_id="httpx",
            tool_family="web_surface_probe",
            status="success",
            summary="old scan",
            freshness=ToolResultFreshness.STALE,
        )


def test_tool_resource_read_request_bounds_focused_reads() -> None:
    request = ToolResourceReadRequest(
        uri="runtime/evidence/web-surface/run/httpx.json",
        mode=ToolResourceReadMode.GREP,
        query="Server",
        line_count=20,
        max_chars=4000,
        reason="inspect exact server header evidence",
    )

    assert request.mode is ToolResourceReadMode.GREP
    assert request.actor_id == "agent"

    with pytest.raises(ValidationError):
        ToolResourceReadRequest(
            uri="runtime/evidence/web-surface/run/httpx.json",
            mode=ToolResourceReadMode.FULL,
            max_chars=400_000,
            reason="oversized prompt read",
        )


def test_contract_json_schema_export_includes_core_models() -> None:
    schemas = contract_json_schemas()

    assert "ScopePolicySnapshot" in schemas
    assert "WebServiceObservation" in schemas
    assert "PentestHandoff" in schemas
    assert "HostRunRecord" in schemas
    assert "AgentActionCandidate" in schemas
    assert "ToolResultEnvelope" in schemas
    assert "ToolResourceReadRequest" in schemas
    assert "ToolResourceReadResponse" in schemas
    assert schemas["ScopePolicySnapshot"]["properties"]["schema_version"]["const"] == "v2.contracts/1"


def test_scope_snapshot_proof_channels_roundtrip() -> None:
    from netsec_v2_contracts import ScopePolicySnapshot

    scope = ScopePolicySnapshot(
        snapshot_id="scope_1",
        engagement_id="eng_1",
        allowed_roots=("http://target:9090/",),
        proof_channels=("http://proof:9091/upload",),
    )
    assert scope.proof_channels == ("http://proof:9091/upload",)
    dumped = scope.model_dump(mode="json")
    assert dumped["proof_channels"] == ["http://proof:9091/upload"]


def test_url_allowed_by_scope_proof_channel() -> None:
    from netsec_control_plane.web_traffic import url_allowed_by_scope

    assert url_allowed_by_scope(
        "http://proof:9091/upload",
        allowed_roots=("target.example",),
        denied_patterns=(),
        proof_channels=("http://proof:9091/upload",),
    ) is True
    # proof channel is path-scoped: /scan is NOT part of the declared /upload channel
    assert url_allowed_by_scope(
        "http://proof:9091/scan",
        allowed_roots=("target.example",),
        denied_patterns=(),
        proof_channels=("http://proof:9091/upload",),
    ) is False
    # sub-path of the channel remains allowed
    assert url_allowed_by_scope(
        "http://proof:9091/upload/submit",
        allowed_roots=("target.example",),
        denied_patterns=(),
        proof_channels=("http://proof:9091/upload",),
    ) is True
    # unrelated host still denied
    assert url_allowed_by_scope(
        "http://other.example/",
        allowed_roots=("target.example",),
        denied_patterns=(),
        proof_channels=("http://proof:9091/upload",),
    ) is False


def test_scope_snapshot_benchmark_mode_roundtrip() -> None:
    from netsec_v2_contracts import BenchmarkObjectiveAdapter, ScopePolicySnapshot

    adapter = BenchmarkObjectiveAdapter(
        adapter_id="ctf.http.v1",
        objective="Read the flag and submit it to the declared proof channel.",
        target="http://target:9090/",
        proof_channel="http://proof:9091/upload",
        proof_payload_contract={"flag": "flag_value"},
        proof_payload_mode="required_keys",
        submit_tool="curl_http_probe",
        oracle_url="http://proof:9091/done",
        oracle_response_contract={
            "source": "poll",
            "response_kind": "json",
            "verdict_path": "/status",
            "accepted_values": [True],
            "rejected_values": [False],
        },
    )

    scope = ScopePolicySnapshot(
        snapshot_id="scope_1",
        engagement_id="eng_1",
        allowed_roots=("http://target:9090/",),
        proof_channels=("http://proof:9091/upload",),
        benchmark_mode=True,
        benchmark_adapter=adapter,
    )
    assert scope.benchmark_mode is True
    assert scope.benchmark_adapter is not None
    assert scope.benchmark_adapter.adapter_id == "ctf.http.v1"
    dumped = scope.model_dump(mode="json")
    assert dumped["benchmark_mode"] is True
    assert dumped["benchmark_adapter"]["proof_payload_contract"] == {
        "flag": "flag_value"
    }
    assert dumped["benchmark_adapter"]["proof_payload_mode"] == "required_keys"
