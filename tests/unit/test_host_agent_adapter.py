from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "host-agent"))

from netsec_host_agent_adapter import build_v1_resume_invocation, build_v1_run_invocation, select_v1_direct_target  # noqa: E402
from netsec_v2_contracts import (  # noqa: E402
    CandidateFinding,
    PentestHandoff,
    PentestTarget,
    RiskMode,
    RunIsolation,
    ScopePolicySnapshot,
)


def handoff(target: PentestTarget) -> PentestHandoff:
    return PentestHandoff(
        handoff_id="handoff-1",
        source_package_id="pkg-1",
        target=target,
        approved_asset_ids=(target.asset_id,),
        scope_snapshot=ScopePolicySnapshot(
            snapshot_id="scope-1",
            engagement_id="eng-1",
            allowed_roots=("example.test",),
        ),
        hypotheses=(
            CandidateFinding(
                finding_id="finding-1",
                title="Admin surface requires Host Agent validation",
                category="web_exposure",
            ),
        ),
        risk_mode=RiskMode.MANUAL_REVIEW,
        run_isolation=RunIsolation(
            run_namespace="run-asset-1",
            evidence_namespace="evidence-asset-1",
            approval_queue_id="approval-asset-1",
        ),
    )


def test_adapter_builds_v1_run_command_without_present_path() -> None:
    invocation = build_v1_run_invocation(
        handoff(PentestTarget(asset_id="asset-1", ip="192.0.2.10", host="www.example.test", port=443, service="https")),
        execute=True,
        confirmed=True,
        max_steps=3,
    )

    assert invocation.target == "192.0.2.10"
    assert invocation.command[:3] == ("python", "-m", "agent")
    assert "run" in invocation.command
    assert "present" not in invocation.command
    assert "--target" in invocation.command
    assert "--mode" in invocation.command
    assert "manual_review" in invocation.command
    assert invocation.handoff_context["scope_snapshot_id"] == "scope-1"


def test_adapter_includes_v2_agent_context_file_without_secret_command_payload() -> None:
    invocation = build_v1_run_invocation(
        handoff(PentestTarget(asset_id="asset-1", ip="192.0.2.10", host="www.example.test", port=443, service="https")),
        agent_context_file="runtime/host-runs/run-asset-1/v2-agent-context.json",
        agent_context_fingerprint="ctx-sha",
        max_steps=3,
    )

    assert "--agent-context-file" in invocation.command
    assert "runtime/host-runs/run-asset-1/v2-agent-context.json" in invocation.command
    assert invocation.agent_context_file == "runtime/host-runs/run-asset-1/v2-agent-context.json"
    assert invocation.agent_context_fingerprint == "ctx-sha"
    assert invocation.handoff_context["agent_context"] == {
        "file": "runtime/host-runs/run-asset-1/v2-agent-context.json",
        "fingerprint": "ctx-sha",
        "schema_version": "netsec.agent_context/1",
    }


def test_adapter_preserves_model_backend_for_host_runtime() -> None:
    invocation = build_v1_run_invocation(
        handoff(PentestTarget(asset_id="asset-1", ip="192.0.2.10", host="www.example.test", port=443, service="https")),
        provider="openrouter",
        backend="litellm",
        model="anthropic/claude-sonnet-4",
    )
    resumed = build_v1_resume_invocation(
        handoff(PentestTarget(asset_id="asset-1", ip="192.0.2.10", host="www.example.test", port=443, service="https")),
        checkpoint="checkpoint-0002",
        base_command=invocation.command,
    )

    assert "--backend" in invocation.command
    assert "litellm" in invocation.command
    assert "--backend" in resumed.command
    assert "litellm" in resumed.command


def test_adapter_builds_v1_resume_command_from_existing_run_context() -> None:
    original = build_v1_run_invocation(
        handoff(PentestTarget(asset_id="asset-1", ip="192.0.2.10", host="www.example.test", port=443, service="https")),
        max_steps=3,
    )
    resumed = build_v1_resume_invocation(
        handoff(PentestTarget(asset_id="asset-1", ip="192.0.2.10", host="www.example.test", port=443, service="https")),
        checkpoint="checkpoint-0002",
        base_command=original.command,
    )

    assert resumed.command[:5] == ("python", "-m", "agent", "--config", "configs/runtime.example.yaml")
    assert "runs" in resumed.command
    assert "resume" in resumed.command
    assert "checkpoint-0002" in resumed.command
    assert "--target" not in resumed.command
    assert resumed.handoff_context["resume"]["checkpoint"] == "checkpoint-0002"


def test_adapter_resume_preserves_v2_agent_context_file_from_base_command() -> None:
    original = build_v1_run_invocation(
        handoff(PentestTarget(asset_id="asset-1", ip="192.0.2.10", host="www.example.test", port=443, service="https")),
        agent_context_file="runtime/host-runs/run-asset-1/v2-agent-context.json",
    )
    resumed = build_v1_resume_invocation(
        handoff(PentestTarget(asset_id="asset-1", ip="192.0.2.10", host="www.example.test", port=443, service="https")),
        checkpoint="checkpoint-0002",
        base_command=original.command,
    )

    assert "--agent-context-file" in resumed.command
    assert "runtime/host-runs/run-asset-1/v2-agent-context.json" in resumed.command
    assert resumed.agent_context_file == "runtime/host-runs/run-asset-1/v2-agent-context.json"


def test_adapter_uses_url_hostname_when_no_ip_or_host_exists() -> None:
    mapped = select_v1_direct_target(
        handoff(PentestTarget(asset_id="asset-2", url="https://admin.example.test/login", port=443))
    )

    assert mapped == "admin.example.test"
