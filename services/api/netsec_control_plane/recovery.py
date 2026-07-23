from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from agent.storage.session import SessionStore
from netsec_v2_contracts import HostRunRecord


class HostRunRecoveryCheckpointSummary(BaseModel):
    model_config = ConfigDict(extra="ignore")

    checkpoint_id: str
    checkpoint_path: str
    event: str = ""
    phase: str = ""
    step_index: int = 0
    llm_turn_count: int = 0
    created_at: str = ""
    pending_actions: list[str] = Field(default_factory=list)
    is_latest: bool = False


class HostRunRecoveryTranscriptEntry(BaseModel):
    model_config = ConfigDict(extra="ignore")

    timestamp: str
    event_type: str
    step_index: int | None = None
    phase: str | None = None
    summary: str


class HostRunRecoveryFlowSummary(BaseModel):
    model_config = ConfigDict(extra="ignore")

    turn_count: int = 0
    checkpoint_count: int = 0
    human_gate_count: int = 0
    tool_feedback_count: int = 0
    resume_count: int = 0
    phase_sequence: list[str] = Field(default_factory=list)
    selected_target: str = ""
    latest_phase: str = ""
    latest_step_index: int = 0
    last_control_action: str = ""
    last_control_reason: str = ""
    latest_checkpoint: str = ""
    resume_ready: bool = False
    pending_actions: list[str] = Field(default_factory=list)


class HostRunRecoverySessionIndex(BaseModel):
    model_config = ConfigDict(extra="ignore")

    run_id: str = ""
    created_at: str = ""
    updated_at: str = ""
    turn_count: int = 0
    checkpoint_count: int = 0
    latest_checkpoint: str = ""
    latest_checkpoint_at: str = ""
    latest_phase: str = ""
    latest_step_index: int = 0
    mode: str = ""
    planner: str = ""
    target_input_type: str = ""
    selected_target: str = ""
    pending_actions: list[str] = Field(default_factory=list)
    last_control_action: str = ""
    last_control_reason: str = ""
    recommended_skills: list[dict[str, Any]] = Field(default_factory=list)
    loaded_skills: list[dict[str, Any]] = Field(default_factory=list)
    recommended_knowledge: list[dict[str, Any]] = Field(default_factory=list)
    loaded_knowledge: list[dict[str, Any]] = Field(default_factory=list)
    llm_provider: str = ""
    llm_model: str = ""
    llm_base_url: str = ""
    llm_api_path: str = ""
    llm_auth_env: str = ""
    recap_path: str = ""
    latest_recap_at: str = ""
    latest_recap_phase: str = ""
    latest_recap_step_index: int = 0
    metasploit_path: str = ""
    latest_metasploit_at: str = ""
    latest_metasploit_kind: str = ""
    source_run_id: str = ""
    source_checkpoint_id: str = ""
    source_checkpoint_path: str = ""
    source_checkpoint_at: str = ""
    resume_fork_reason: str = ""
    resume_ready: bool = False
    llm_usage_path: str = ""
    llm_usage_totals: dict[str, int] = Field(default_factory=dict)
    llm_budget: dict[str, Any] = Field(default_factory=dict)
    llm_last_route: dict[str, Any] = Field(default_factory=dict)
    tool_runtime_manifest_path: str = ""
    tool_runtime_manifest_snapshot: str = ""
    tool_runtime_manifest_hash: str = ""
    tool_runtime_manifest_phase: str = ""
    tool_runtime_manifest_runtime_model: str = ""


class HostRunRecoveryLLMUsage(BaseModel):
    model_config = ConfigDict(extra="ignore")

    totals: dict[str, int] = Field(default_factory=dict)
    recent: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    count: int = 0
    budget: dict[str, Any] = Field(default_factory=dict)
    budget_events: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    last_route: dict[str, Any] = Field(default_factory=dict)
    routes: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    path: str = ""


class HostRunToolRuntimeManifestSummary(BaseModel):
    model_config = ConfigDict(extra="ignore")

    available: bool = False
    path: str = ""
    snapshot_path: str = ""
    manifest_hash: str = ""
    runtime_model: str = ""
    phase: str = ""
    mode: str = ""
    bootstrap_tool_count: int = 0
    registered_native_tool_count: int = 0
    missing_native_tool_count: int = 0
    gated_native_tool_count: int = 0
    external_mcp_tool_count: int = 0
    top_native_tools: tuple[str, ...] = Field(default_factory=tuple)
    missing_native_tools: tuple[str, ...] = Field(default_factory=tuple)
    warnings: tuple[str, ...] = Field(default_factory=tuple)


class HostRunSnapshotCheck(BaseModel):
    model_config = ConfigDict(extra="ignore")

    ok: bool = False
    reason: str | None = None
    manifest_path: str | None = None
    files: list[dict[str, Any]] = Field(default_factory=list)


class HostRunRecoveryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    run_id: str
    host_run: HostRunRecord
    run_dir: str | None = None
    session_dir: str | None = None
    session_available: bool = False
    snapshot_check: HostRunSnapshotCheck | None = None
    session_index: HostRunRecoverySessionIndex = Field(default_factory=HostRunRecoverySessionIndex)
    flow: HostRunRecoveryFlowSummary = Field(default_factory=HostRunRecoveryFlowSummary)
    checkpoint_summaries: tuple[HostRunRecoveryCheckpointSummary, ...] = Field(default_factory=tuple)
    transcript_tail: tuple[HostRunRecoveryTranscriptEntry, ...] = Field(default_factory=tuple)
    latest_checkpoint: HostRunRecoveryCheckpointSummary | None = None
    latest_recap: dict[str, Any] | None = None
    llm_usage: HostRunRecoveryLLMUsage = Field(default_factory=HostRunRecoveryLLMUsage)
    tool_runtime_manifest: HostRunToolRuntimeManifestSummary = Field(default_factory=HostRunToolRuntimeManifestSummary)


def build_host_run_recovery_response(
    engagement_id: str,
    host_run: HostRunRecord,
    *,
    limit: int = 12,
) -> HostRunRecoveryResponse:
    run_dir = _resolve_run_dir(host_run)
    if run_dir is None:
        return HostRunRecoveryResponse(
            engagement_id=engagement_id,
            run_id=host_run.run_id,
            host_run=host_run,
        )

    session = SessionStore.open_existing(run_dir, host_run.run_id)
    session_index = HostRunRecoverySessionIndex.model_validate(session.load_session_index())
    session_available = session.has_session_data()
    session_dir = str(session.session_dir)

    if not session_available:
        return HostRunRecoveryResponse(
            engagement_id=engagement_id,
            run_id=host_run.run_id,
            host_run=host_run,
            run_dir=str(run_dir),
            session_dir=session_dir,
            session_available=False,
            session_index=session_index,
        )

    replay_summary = session.build_replay_summary(limit=limit)
    flow = HostRunRecoveryFlowSummary.model_validate(replay_summary.get("flow", {}))
    llm_usage = HostRunRecoveryLLMUsage.model_validate(replay_summary.get("llm_usage", {}))
    tool_runtime_manifest = _tool_runtime_manifest_summary(session, session_index)
    checkpoint_summaries = tuple(
        _mark_latest_checkpoint(
            HostRunRecoveryCheckpointSummary.model_validate(item),
            latest_checkpoint_path=str(session_index.latest_checkpoint or ""),
        )
        for item in session.list_checkpoint_summaries()
    )
    latest_checkpoint = checkpoint_summaries[-1] if checkpoint_summaries else None
    transcript_tail = tuple(
        HostRunRecoveryTranscriptEntry.model_validate(item)
        for item in replay_summary.get("recent_events", [])
        if isinstance(item, dict)
    )
    snapshot_check = HostRunSnapshotCheck.model_validate(session.verify_snapshots())
    latest_recap = replay_summary.get("runtime_recap", {}).get("latest") if isinstance(replay_summary.get("runtime_recap"), dict) else None

    return HostRunRecoveryResponse(
        engagement_id=engagement_id,
        run_id=host_run.run_id,
        host_run=host_run,
        run_dir=str(run_dir),
        session_dir=session_dir,
        session_available=True,
        snapshot_check=snapshot_check,
        session_index=session_index,
        flow=flow,
        checkpoint_summaries=checkpoint_summaries,
        transcript_tail=transcript_tail,
        latest_checkpoint=latest_checkpoint,
        latest_recap=latest_recap if isinstance(latest_recap, dict) else None,
        llm_usage=llm_usage,
        tool_runtime_manifest=tool_runtime_manifest,
    )


def _resolve_run_dir(host_run: HostRunRecord) -> Path | None:
    uri = str(host_run.log_artifact_uri or "").strip()
    if not uri:
        return None
    path = Path(uri)
    if path.is_file():
        path = path.parent
    while path.name in {"session", "checkpoints", "snapshots"}:
        path = path.parent
    return path


def _mark_latest_checkpoint(
    checkpoint: HostRunRecoveryCheckpointSummary,
    *,
    latest_checkpoint_path: str,
) -> HostRunRecoveryCheckpointSummary:
    if latest_checkpoint_path and checkpoint.checkpoint_path == latest_checkpoint_path:
        return checkpoint.model_copy(update={"is_latest": True})
    return checkpoint


def _tool_runtime_manifest_summary(
    session: SessionStore,
    session_index: HostRunRecoverySessionIndex,
) -> HostRunToolRuntimeManifestSummary:
    try:
        manifest = session.load_tool_runtime_manifest() or {}
    except (OSError, json.JSONDecodeError):
        manifest = {}
    if not manifest:
        return HostRunToolRuntimeManifestSummary(
            path=session_index.tool_runtime_manifest_path,
            snapshot_path=session_index.tool_runtime_manifest_snapshot,
            manifest_hash=session_index.tool_runtime_manifest_hash,
        )
    metrics = manifest.get("metrics") if isinstance(manifest.get("metrics"), dict) else {}
    native_tools = manifest.get("registered_native_tools") if isinstance(manifest.get("registered_native_tools"), list) else []
    top_native_tools = tuple(
        str(item.get("tool_id") or "")
        for item in native_tools[:8]
        if isinstance(item, dict) and str(item.get("tool_id") or "")
    )
    missing_native_tools = tuple(
        str(item.get("tool_id") or "")
        for item in native_tools
        if isinstance(item, dict)
        and item.get("availability") == "missing"
        and str(item.get("tool_id") or "")
    )[:8]
    warnings = tuple(str(item) for item in (manifest.get("warnings") or [])[:8] if str(item).strip())
    return HostRunToolRuntimeManifestSummary(
        available=True,
        path=session_index.tool_runtime_manifest_path or str(session.tool_runtime_manifest_path),
        snapshot_path=session_index.tool_runtime_manifest_snapshot,
        manifest_hash=str(manifest.get("manifest_hash") or session_index.tool_runtime_manifest_hash),
        runtime_model=str(manifest.get("runtime_model") or session_index.tool_runtime_manifest_runtime_model),
        phase=str(manifest.get("phase") or session_index.tool_runtime_manifest_phase),
        mode=str(manifest.get("mode") or session_index.mode),
        bootstrap_tool_count=_int_metric(metrics, "bootstrap_tool_count"),
        registered_native_tool_count=_int_metric(metrics, "registered_native_tool_count"),
        missing_native_tool_count=_int_metric(metrics, "missing_native_tool_count"),
        gated_native_tool_count=_int_metric(metrics, "gated_native_tool_count"),
        external_mcp_tool_count=_int_metric(metrics, "external_mcp_tool_count"),
        top_native_tools=top_native_tools,
        missing_native_tools=missing_native_tools,
        warnings=warnings,
    )


def _int_metric(metrics: dict[str, Any], key: str) -> int:
    try:
        return int(metrics.get(key) or 0)
    except (TypeError, ValueError):
        return 0
