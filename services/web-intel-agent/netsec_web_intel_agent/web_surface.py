from __future__ import annotations

import hashlib
import re
import json
import shutil
import subprocess
import xml.etree.ElementTree as ET
from collections.abc import Iterable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit, urljoin
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .technology import normalize_technology_tokens

from netsec_v2_contracts import (
    Asset,
    AssetRelation,
    AssetStatus,
    AssetType,
    CandidateFinding,
    ContractViolation,
    EvidenceReference,
    EvidenceStage,
    EvidenceType,
    RelationType,
    TargetBinding,
    ToolArtifactKind,
    ToolArtifactReference,
    ToolResourceReadHint,
    ToolResultContextLane,
    ToolResultContextPolicy,
    ToolResultEnvelope,
    ToolResultFreshness,
    WebServiceObservation,
    WebSurface,
    canonical_endpoint,
    endpoint_origin,
    require_asset_approved,
    require_stage1_action_allowed,
)


class NucleiSafeTemplatePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    allowed_severities: tuple[str, ...] = ("info", "low", "medium")
    include_tags: tuple[str, ...] = ("exposure", "misconfig", "tech")
    exclude_tags: tuple[str, ...] = (
        "rce",
        "intrusive",
        "dos",
        "exploit",
        "exploitation",
        "bruteforce",
        "fuzz",
        "oast",
        "credential-stuffing",
    )

    @field_validator("allowed_severities", "include_tags", "exclude_tags")
    @classmethod
    def normalize_values(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(_dedupe(str(value).strip().lower() for value in values))

    @model_validator(mode="after")
    def require_stage1_safe_bounds(self) -> NucleiSafeTemplatePolicy:
        unsafe_severities = {"high", "critical"}
        requested_unsafe = unsafe_severities & set(self.allowed_severities)
        if requested_unsafe:
            raise ValueError(f"Stage 1 nuclei safe policy cannot allow severities: {sorted(requested_unsafe)}")
        if not self.include_tags:
            raise ValueError("Stage 1 nuclei safe policy requires at least one include tag")
        return self

    def command_args(self) -> tuple[str, ...]:
        args = [
            "-severity",
            ",".join(self.allowed_severities),
            "-tags",
            ",".join(self.include_tags),
        ]
        if self.exclude_tags:
            args.extend(["-exclude-tags", ",".join(self.exclude_tags)])
        return tuple(args)


class WebSurfaceProbeProfile(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    tool_names: tuple[str, ...] = Field(default_factory=tuple)
    dry_run: bool = True
    max_assets: int | None = Field(default=None, ge=0)
    max_parallel_assets: int = Field(default=8, ge=1, le=32)
    httpx_timeout_seconds: int = Field(default=20, ge=3, le=120)
    include_httpx: bool = True
    httpx_tech_detect: bool = True
    include_tlsx: bool = True
    include_wafw00f: bool = True
    include_cdncheck: bool = True
    include_katana: bool = False
    include_nuclei_safe: bool = False
    include_naabu: bool = False
    include_nmap: bool = False
    nuclei_safe_policy: NucleiSafeTemplatePolicy = Field(default_factory=NucleiSafeTemplatePolicy)
    # A crawl discovers endpoints; it does not describe them.  After the first
    # pass, every endpoint that was discovered but never requested is probed
    # once (status/title/location) so that "found by the crawler" and "looked
    # at by a tool" cannot be confused.  The bound keeps a large crawl from
    # turning into an unbounded sweep.
    include_endpoint_closure: bool = True
    endpoint_closure_max_targets: int = Field(default=40, ge=0, le=200)
    # Cookies/headers of an already-authenticated session for this target.
    # Login-wall targets expose their real endpoint set only to an
    # authenticated crawler, so the session is a probe *input*, not a per-tool
    # special case.  Stored as (name, value) pairs so the frozen profile stays
    # hashable.
    session_cookies: tuple[tuple[str, str], ...] = Field(default_factory=tuple)
    session_headers: tuple[tuple[str, str], ...] = Field(default_factory=tuple)


class WebSurfaceProbeCommand(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    tool_name: str = Field(min_length=1)
    asset_id: str = Field(min_length=1)
    argv: tuple[str, ...] = Field(min_length=1)
    stdin: str | None = None
    env_keys: tuple[str, ...] = Field(default_factory=tuple)
    safe_only: bool = True
    evidence_hint: str | None = None


class WebSurfaceProbeCommandResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    command: WebSurfaceProbeCommand
    exit_code: int
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    stdout_truncated: bool = False
    stderr_truncated: bool = False


class WebAgentContextSummary(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = ""
    context_fingerprint: str = ""
    engagement_id: str = ""
    agent_role: str = ""
    current_phase: str = ""
    target_asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    target_asset_values: tuple[str, ...] = Field(default_factory=tuple)
    skill_names: tuple[str, ...] = Field(default_factory=tuple)
    knowledge_source_ids: tuple[str, ...] = Field(default_factory=tuple)
    allowed_tool_groups: tuple[str, ...] = Field(default_factory=tuple)
    blocked_tool_groups: tuple[str, ...] = Field(default_factory=tuple)
    human_gate_points: tuple[str, ...] = Field(default_factory=tuple)
    evidence_requirements: tuple[str, ...] = Field(default_factory=tuple)
    autonomy_mode: str = ""
    hard_boundaries: tuple[str, ...] = Field(default_factory=tuple)
    soft_constraints: tuple[str, ...] = Field(default_factory=tuple)
    drift_signals: tuple[str, ...] = Field(default_factory=tuple)
    stall_recovery_actions: tuple[str, ...] = Field(default_factory=tuple)
    operator_override: str = ""
    tool_discovery_strategy: str = ""
    callable_tool_ids: tuple[str, ...] = Field(default_factory=tuple)
    missing_tool_ids: tuple[str, ...] = Field(default_factory=tuple)
    tool_group_summaries: tuple[str, ...] = Field(default_factory=tuple)
    tool_prompt_instructions: tuple[str, ...] = Field(default_factory=tuple)
    tool_warnings: tuple[str, ...] = Field(default_factory=tuple)
    recommended_actions: tuple[str, ...] = Field(default_factory=tuple)
    task_prompt: str = ""
    warnings: tuple[str, ...] = Field(default_factory=tuple)


class WebSurfaceCommandFailure(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    asset_id: str
    target: str
    tool_name: str
    exit_code: int
    timed_out: bool = False
    failure_category: str
    failure_reason: str
    repair_hint: str
    stderr_preview: str = ""


class WebSurfaceRepairAction(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    action_id: str = Field(min_length=1)
    failure_category: str = Field(min_length=1)
    action_type: str = Field(min_length=1)
    title: str = Field(min_length=1)
    affected_asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    affected_targets: tuple[str, ...] = Field(default_factory=tuple)
    tool_names: tuple[str, ...] = Field(default_factory=tuple)
    operator_action: str = Field(min_length=1)
    agent_instruction: str = Field(min_length=1)
    safety_level: str = "stage1_safe_local_or_profile_change"
    requires_user_confirmation: bool = False
    auto_retry_eligible: bool = False
    retry_after_action: bool = True
    suggested_profile_updates: dict[str, Any] = Field(default_factory=dict)
    suggested_readiness_checks: tuple[str, ...] = Field(default_factory=tuple)


class WebSurfaceRepairPlan(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    plan_id: str = Field(min_length=1)
    status: str = "not_required"
    context_fingerprint: str | None = None
    failure_count: int = 0
    action_count: int = 0
    requires_user_confirmation: bool = False
    auto_retry_eligible: bool = False
    actions: tuple[WebSurfaceRepairAction, ...] = Field(default_factory=tuple)
    resume_instruction: str = ""
    safety_notes: tuple[str, ...] = Field(default_factory=tuple)


class WebSurfaceRelationHint(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    relation_type: RelationType
    to_asset_id: str = Field(min_length=1)
    confidence: float = Field(default=0.75, ge=0.0, le=1.0)
    evidence_refs: tuple[EvidenceReference, ...] = Field(default_factory=tuple)


class ExtractedAsnSignals(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    relation_hints: tuple[WebSurfaceRelationHint, ...] = Field(default_factory=tuple)
    technology_tokens: tuple[str, ...] = Field(default_factory=tuple)


class WebAgentWorkerReport(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    worker_name: str
    status: str
    asset_id: str | None = None
    context_fingerprint: str | None = None
    planned_command_count: int = 0
    executed_command_count: int = 0
    failure_count: int = 0
    warning_count: int = 0
    finding_count: int = 0
    evidence_ref_count: int = 0
    recommended_next_steps: tuple[str, ...] = Field(default_factory=tuple)


class WebSurfaceToolAvailability(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    binary: str
    available: bool
    resolved_path: str | None = None


class WebSurfaceProbeAssetResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    asset_id: str
    target: str
    agent_context_fingerprint: str | None = None
    planned_commands: tuple[WebSurfaceProbeCommand, ...] = Field(default_factory=tuple)
    command_results: tuple[WebSurfaceProbeCommandResult, ...] = Field(default_factory=tuple)
    tool_result_envelopes: tuple[ToolResultEnvelope, ...] = Field(default_factory=tuple)
    command_failures: tuple[WebSurfaceCommandFailure, ...] = Field(default_factory=tuple)
    repair_actions: tuple[WebSurfaceRepairAction, ...] = Field(default_factory=tuple)
    worker_reports: tuple[WebAgentWorkerReport, ...] = Field(default_factory=tuple)
    web_surface: WebSurface = Field(default_factory=WebSurface)
    relations: tuple[AssetRelation, ...] = Field(default_factory=tuple)
    candidate_findings: tuple[CandidateFinding, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[EvidenceReference, ...] = Field(default_factory=tuple)
    warnings: tuple[str, ...] = Field(default_factory=tuple)


class WebSurfaceProbeRunResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: str = Field(min_length=1)
    dry_run: bool
    agent_context: WebAgentContextSummary | None = None
    asset_results: tuple[WebSurfaceProbeAssetResult, ...] = Field(default_factory=tuple)
    planned_commands: tuple[WebSurfaceProbeCommand, ...] = Field(default_factory=tuple)
    command_results: tuple[WebSurfaceProbeCommandResult, ...] = Field(default_factory=tuple)
    tool_result_envelopes: tuple[ToolResultEnvelope, ...] = Field(default_factory=tuple)
    command_failures: tuple[WebSurfaceCommandFailure, ...] = Field(default_factory=tuple)
    repair_plan: WebSurfaceRepairPlan | None = None
    worker_reports: tuple[WebAgentWorkerReport, ...] = Field(default_factory=tuple)
    web_surface: WebSurface = Field(default_factory=WebSurface)
    relations: tuple[AssetRelation, ...] = Field(default_factory=tuple)
    candidate_findings: tuple[CandidateFinding, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[EvidenceReference, ...] = Field(default_factory=tuple)
    warnings: tuple[str, ...] = Field(default_factory=tuple)
    truncated: bool = False


class WebSurfaceArtifact(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    artifact_uri: str = Field(min_length=1)
    artifact_hash: str = Field(min_length=1)
    byte_count: int = Field(ge=0)


class WebSurfaceCommandRunner(Protocol):
    def run(self, command: WebSurfaceProbeCommand) -> WebSurfaceProbeCommandResult: ...


class WebSurfaceArtifactStore:
    """Writes Web surface command output artifacts for later evidence review."""

    def __init__(self, root: str | Path = "runtime/evidence/web-surface") -> None:
        self.root = Path(root)

    def write_command_result(
        self,
        *,
        run_id: str,
        asset: Asset,
        command: WebSurfaceProbeCommand,
        result: WebSurfaceProbeCommandResult,
    ) -> WebSurfaceArtifact:
        document = {
            "schema_version": "netsec.web_surface_artifact/1",
            "run_id": run_id,
            "asset_id": asset.asset_id,
            "asset_type": asset.asset_type.value,
            "asset_value": asset.value,
            # The executed argv may carry a session cookie; the artefact keeps
            # the request shape and drops the secret.
            "command": command.model_copy(
                update={"argv": redact_command_arguments(command.argv)}
            ).model_dump(mode="json"),
            "result": result.model_copy(
                update={
                    "command": result.command.model_copy(
                        update={"argv": redact_command_arguments(result.command.argv)}
                    )
                }
            ).model_dump(mode="json"),
        }
        payload = json.dumps(document, ensure_ascii=False, sort_keys=True, indent=2).encode("utf-8")
        digest = hashlib.sha256(payload).hexdigest()
        artifact_path = (
            self.root
            / _safe_path_part(run_id)
            / _safe_path_part(asset.asset_id)
            / f"{_safe_path_part(command.tool_name)}-{digest[:12]}.json"
        )
        artifact_path.parent.mkdir(parents=True, exist_ok=True)
        artifact_path.write_bytes(payload)
        return WebSurfaceArtifact(
            artifact_uri=artifact_path.as_posix(),
            artifact_hash=f"sha256:{digest}",
            byte_count=len(payload),
        )


class WebSurfaceToolExecutionPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    allowed_binaries: tuple[str, ...] = (
        "pd-httpx",
        "tlsx",
        "wafw00f",
        "cdncheck",
        "katana",
        "nuclei",
        "naabu",
        "nmap",
    )
    timeout_seconds: float = Field(default=120.0, gt=0)
    max_stdout_bytes: int = Field(default=2_000_000, ge=1024)
    max_stderr_bytes: int = Field(default=200_000, ge=1024)


class LocalWebSurfaceCommandRunner:
    """Local subprocess runner for non-destructive Web surface tooling."""

    def __init__(self, policy: WebSurfaceToolExecutionPolicy | None = None) -> None:
        self.policy = policy or WebSurfaceToolExecutionPolicy()

    def run(self, command: WebSurfaceProbeCommand) -> WebSurfaceProbeCommandResult:
        if not command.safe_only:
            return WebSurfaceProbeCommandResult(
                command=command,
                exit_code=126,
                stderr="command is not marked safe_only",
            )
        if not self._is_allowed(command.argv[0]):
            return WebSurfaceProbeCommandResult(
                command=command,
                exit_code=126,
                stderr=f"binary {command.argv[0]!r} is not allowed for Web surface probing",
            )
        try:
            completed = subprocess.run(
                list(command.argv),
                check=False,
                capture_output=True,
                text=True,
                input=command.stdin,
                timeout=self.policy.timeout_seconds,
            )
        except FileNotFoundError:
            return WebSurfaceProbeCommandResult(
                command=command,
                exit_code=127,
                stderr=f"binary {command.argv[0]!r} was not found",
            )
        except subprocess.TimeoutExpired as exc:
            stdout = _coerce_output(exc.stdout)
            stderr = _coerce_output(exc.stderr) or "command timed out"
            return WebSurfaceProbeCommandResult(
                command=command,
                exit_code=124,
                stdout=_truncate_text(stdout, self.policy.max_stdout_bytes),
                stderr=_truncate_text(stderr, self.policy.max_stderr_bytes),
                timed_out=True,
                stdout_truncated=_is_truncated(stdout, self.policy.max_stdout_bytes),
                stderr_truncated=_is_truncated(stderr, self.policy.max_stderr_bytes),
            )
        stdout = completed.stdout or ""
        stderr = completed.stderr or ""
        return WebSurfaceProbeCommandResult(
            command=command,
            exit_code=completed.returncode,
            stdout=_truncate_text(stdout, self.policy.max_stdout_bytes),
            stderr=_truncate_text(stderr, self.policy.max_stderr_bytes),
            stdout_truncated=_is_truncated(stdout, self.policy.max_stdout_bytes),
            stderr_truncated=_is_truncated(stderr, self.policy.max_stderr_bytes),
        )

    def inspect_tools(self) -> tuple[WebSurfaceToolAvailability, ...]:
        return tuple(
            WebSurfaceToolAvailability(
                binary=binary,
                available=(resolved := shutil.which(binary)) is not None,
                resolved_path=resolved,
            )
            for binary in self.policy.allowed_binaries
        )

    def _is_allowed(self, binary: str) -> bool:
        requested = {binary, Path(binary).name}
        return bool(requested & set(self.policy.allowed_binaries))


class WebSurfaceProbeWorker:
    def __init__(
        self,
        *,
        runner: WebSurfaceCommandRunner | None = None,
        artifact_store: WebSurfaceArtifactStore | None = None,
    ) -> None:
        self.runner = runner
        self.artifact_store = artifact_store

    def run(
        self,
        assets: Sequence[Asset],
        *,
        profile: WebSurfaceProbeProfile | None = None,
        agent_context: WebAgentContextSummary | Mapping[str, Any] | None = None,
        extra_probe_urls: Sequence[str] = (),
    ) -> WebSurfaceProbeRunResult:
        active_profile = profile or WebSurfaceProbeProfile()
        context_summary = summarize_web_agent_context(agent_context)
        require_stage1_action_allowed("web_surface_probe")
        run_id = f"web_surface_{uuid4().hex}"
        approved_assets = _approved_assets(assets)
        max_assets = active_profile.max_assets if active_profile.max_assets is not None else len(approved_assets)
        truncated = len(approved_assets) > max_assets
        selected_assets = approved_assets[:max_assets]
        warnings = list(context_summary.warnings if context_summary is not None else ())
        if truncated:
            warnings.append(f"web surface asset quota truncated {len(approved_assets)} assets to {max_assets}")
        context_asset_ids = set(context_summary.target_asset_ids) if context_summary is not None else set()
        if context_asset_ids:
            out_of_context_asset_ids = [asset.asset_id for asset in selected_assets if asset.asset_id not in context_asset_ids]
            if out_of_context_asset_ids:
                warnings.append(
                    "agent context target mismatch for assets: " + ", ".join(out_of_context_asset_ids[:8])
                )

        def _probe_one(asset: Asset) -> WebSurfaceProbeAssetResult:
            return self._probe_asset(
                asset,
                profile=active_profile,
                run_id=run_id,
                agent_context=context_summary,
                extra_probe_urls=tuple(
                    url for url in extra_probe_urls if str(url).strip()
                ),
            )

        parallel_workers = max(1, active_profile.max_parallel_assets)
        if parallel_workers == 1:
            asset_results = tuple(_probe_one(asset) for asset in selected_assets)
        else:
            with ThreadPoolExecutor(
                max_workers=parallel_workers,
                thread_name_prefix="web-surface-probe",
            ) as pool:
                asset_results = tuple(pool.map(_probe_one, selected_assets))
        command_failures = tuple(failure for result in asset_results for failure in result.command_failures)
        repair_plan = build_web_surface_repair_plan(
            run_id=run_id,
            failures=command_failures,
            context_summary=context_summary,
            dry_run=active_profile.dry_run,
        )
        asset_results = _attach_repair_actions_to_asset_results(asset_results, repair_plan)
        worker_reports = tuple(
            [
                _run_worker_report(
                    asset_results=asset_results,
                    context_summary=context_summary,
                    warnings=tuple(warnings),
                    truncated=truncated,
                ),
                *(report for result in asset_results for report in result.worker_reports),
            ]
        )
        return WebSurfaceProbeRunResult(
            run_id=run_id,
            dry_run=active_profile.dry_run,
            agent_context=context_summary,
            asset_results=asset_results,
            planned_commands=tuple(command for result in asset_results for command in result.planned_commands),
            command_results=tuple(command for result in asset_results for command in result.command_results),
            tool_result_envelopes=tuple(
                envelope for result in asset_results for envelope in result.tool_result_envelopes
            ),
            command_failures=command_failures,
            repair_plan=repair_plan,
            worker_reports=worker_reports,
            web_surface=_merge_web_surfaces(result.web_surface for result in asset_results),
            relations=tuple(relation for result in asset_results for relation in result.relations),
            candidate_findings=tuple(finding for result in asset_results for finding in result.candidate_findings),
            evidence_refs=tuple(ref for result in asset_results for ref in result.evidence_refs),
            warnings=tuple([*warnings, *(warning for result in asset_results for warning in result.warnings)]),
            truncated=truncated,
        )

    def _probe_asset(
        self,
        asset: Asset,
        *,
        profile: WebSurfaceProbeProfile,
        run_id: str,
        agent_context: WebAgentContextSummary | None,
        extra_probe_urls: tuple[str, ...] = (),
    ) -> WebSurfaceProbeAssetResult:
        context_fingerprint = agent_context.context_fingerprint if agent_context is not None else None
        context_warnings: list[str] = []
        if agent_context is not None and agent_context.target_asset_ids and asset.asset_id not in agent_context.target_asset_ids:
            context_warnings.append(
                f"asset {asset.asset_id} is outside the supplied Agent Context target_asset_ids"
            )
        try:
            target = web_probe_target(asset)
        except ContractViolation as exc:
            warnings = (*context_warnings, str(exc))
            return WebSurfaceProbeAssetResult(
                asset_id=asset.asset_id,
                target=asset.value,
                agent_context_fingerprint=context_fingerprint,
                worker_reports=(
                    _asset_worker_report(
                        asset_id=asset.asset_id,
                        context_summary=agent_context,
                        planned_command_count=0,
                        executed_command_count=0,
                        failure_count=1,
                        warning_count=len(warnings),
                        finding_count=0,
                        evidence_ref_count=0,
                    ),
                ),
                warnings=warnings,
            )
        commands = tuple(_commands_for_asset(asset, target, profile=profile))
        if profile.dry_run:
            warnings = tuple(context_warnings)
            surface = _surface_from_target(target)
            return WebSurfaceProbeAssetResult(
                asset_id=asset.asset_id,
                target=target,
                agent_context_fingerprint=context_fingerprint,
                planned_commands=commands,
                worker_reports=(
                    _asset_worker_report(
                        asset_id=asset.asset_id,
                        context_summary=agent_context,
                        planned_command_count=len(commands),
                        executed_command_count=0,
                        failure_count=0,
                        warning_count=len(warnings),
                        finding_count=0,
                        evidence_ref_count=0,
                    ),
                ),
                web_surface=surface,
                relations=_relations_for_asset_surface(asset, surface),
                warnings=warnings,
            )
        if self.runner is None:
            warnings = (*context_warnings, "web surface runner is required when dry_run is false")
            surface = _surface_from_target(target)
            return WebSurfaceProbeAssetResult(
                asset_id=asset.asset_id,
                target=target,
                agent_context_fingerprint=context_fingerprint,
                planned_commands=commands,
                worker_reports=(
                    _asset_worker_report(
                        asset_id=asset.asset_id,
                        context_summary=agent_context,
                        planned_command_count=len(commands),
                        executed_command_count=0,
                        failure_count=1,
                        warning_count=len(warnings),
                        finding_count=0,
                        evidence_ref_count=0,
                    ),
                ),
                warnings=warnings,
                web_surface=surface,
                relations=_relations_for_asset_surface(asset, surface),
            )
        results: list[WebSurfaceProbeCommandResult] = []
        warnings: list[str] = list(context_warnings)
        failures: list[WebSurfaceCommandFailure] = []
        evidence_refs: list[EvidenceReference] = []
        tool_result_envelopes: list[ToolResultEnvelope] = []
        # A planned target is not an observed Web surface.  Only promote the
        # target-derived URL/service shell after at least one command has
        # actually succeeded; otherwise a missing local binary would make a
        # completely failed run look handoff-ready.
        surface_fragments: list[WebSurface] = []
        has_successful_observation = False
        relation_hints: list[WebSurfaceRelationHint] = []
        findings: list[CandidateFinding] = []

        def _execute_command(command: WebSurfaceProbeCommand) -> None:
            """Run one planned command and fold its parsed output in.

            Shared by the first pass and the endpoint-closure pass so both
            produce the same evidence refs, tool envelopes and repaired
            failures.
            """

            nonlocal has_successful_observation
            result = self.runner.run(command)
            results.append(result)
            failure: WebSurfaceCommandFailure | None = None
            if result.exit_code != 0:
                failure = classify_web_surface_command_failure(result, asset=asset, target=target)
                failures.append(failure)
                warnings.append(
                    f"{command.tool_name} exited {result.exit_code} for {target} "
                    f"({failure.failure_category}): {failure.repair_hint}"
                )
            artifact: WebSurfaceArtifact | None = None
            command_evidence_ref: EvidenceReference | None = None
            if result.stdout or result.stderr:
                if self.artifact_store is not None:
                    artifact = self.artifact_store.write_command_result(
                        run_id=run_id,
                        asset=asset,
                        command=command,
                        result=result,
                    )
                command_evidence_ref = _evidence_ref(run_id, asset, command, result, artifact=artifact)
                evidence_refs.append(command_evidence_ref)
            parsed = parse_web_surface_command_result(
                result,
                run_id=run_id,
                asset=asset,
            )
            parsed = _materialize_screenshot_hints(
                parsed,
                run_id=run_id,
                asset=asset,
                source_tool=command.tool_name,
            )
            parsed = _attach_command_evidence_to_parsed_result(parsed, command_evidence_ref)
            tool_result_envelopes.append(
                _web_tool_result_envelope(
                    run_id=run_id,
                    asset=asset,
                    target=target,
                    command=command,
                    result=result,
                    parsed=parsed,
                    artifact=artifact,
                    evidence_ref=command_evidence_ref,
                    failure=failure,
                    agent_context=agent_context,
                )
            )
            if result.exit_code == 0:
                if not has_successful_observation:
                    surface_fragments.append(_surface_from_target(target))
                    has_successful_observation = True
                surface_fragments.append(parsed.web_surface)
                relation_hints.extend(parsed.relation_hints)
                findings.extend(parsed.candidate_findings)
            warnings.extend(parsed.warnings)

        for command in commands:
            _execute_command(command)
        # First pass done: the crawl told us which endpoints exist.  Close the
        # loop by probing the ones no command has requested yet, so "the
        # crawler saw it" can never be mistaken for "we looked at it".
        # Explicit closure targets supplied by the caller (the control plane
        # passes the endpoints its coverage read model reports as "discovered
        # but never requested", which includes endpoints found *after* this
        # stage-1 crawl -- the crawler/agent discovers more later in the run).
        # They are probed with the same bounded httpx sweep as the crawl-derived
        # ones, so a discovered endpoint cannot stay unprobed just because it
        # was found late.
        requested_so_far = _requested_endpoints(commands)
        explicit_closure: tuple[WebSurfaceProbeCommand, ...] = ()
        if profile.include_httpx and extra_probe_urls:
            explicit_targets: list[str] = []
            seen_targets: set[str] = set()
            for value in extra_probe_urls:
                canonical = canonical_endpoint(value)
                if not canonical or canonical in seen_targets or canonical in requested_so_far:
                    continue
                if endpoint_origin(value) != endpoint_origin(target):
                    continue
                seen_targets.add(canonical)
                explicit_targets.append(value)
                if len(explicit_targets) >= profile.endpoint_closure_max_targets:
                    break
            explicit_closure = tuple(
                WebSurfaceProbeCommand(
                    tool_name="httpx",
                    asset_id=asset.asset_id,
                    argv=(
                        "pd-httpx",
                        "-u",
                        url,
                        "-json",
                        "-silent",
                        "-title",
                        "-td=false",
                        "-status-code",
                        "-location",
                        "-timeout",
                        str(profile.httpx_timeout_seconds),
                        "-retries",
                        "0",
                        *_session_header_args(profile),
                    ),
                    evidence_hint=f"web-surface://{asset.asset_id}/httpx/{url}",
                )
                for url in explicit_targets
            )
            for command in explicit_closure:
                _execute_command(command)
            requested_so_far = _requested_endpoints(commands)
        closure_commands: tuple[WebSurfaceProbeCommand, ...] = ()
        if profile.include_endpoint_closure and profile.endpoint_closure_max_targets > 0:
            closure_commands = _endpoint_closure_commands(
                asset,
                target,
                surface=_merge_web_surfaces(surface_fragments),
                already_requested=_requested_endpoints(commands),
                profile=profile,
                selected_tools=set(profile.tool_names),
            )
            for command in closure_commands:
                _execute_command(command)
        all_commands = (*commands, *explicit_closure, *closure_commands)
        commands = all_commands
        web_surface = _merge_web_surfaces(surface_fragments)
        relations = tuple(
            _dedupe_relations(
                (
                    *_relations_for_asset_surface(asset, web_surface),
                    *_relations_from_hints(asset, relation_hints),
                )
            )
        )
        return WebSurfaceProbeAssetResult(
            asset_id=asset.asset_id,
            target=target,
            agent_context_fingerprint=context_fingerprint,
            planned_commands=commands,
            command_results=tuple(results),
            tool_result_envelopes=tuple(tool_result_envelopes),
            command_failures=tuple(failures),
            worker_reports=(
                _asset_worker_report(
                    asset_id=asset.asset_id,
                    context_summary=agent_context,
                    planned_command_count=len(commands),
                    executed_command_count=len(results),
                    failure_count=len(failures),
                    warning_count=len(warnings),
                    finding_count=len(findings),
                    evidence_ref_count=len(evidence_refs),
                ),
            ),
            web_surface=web_surface,
            relations=relations,
            candidate_findings=tuple(findings),
            evidence_refs=tuple(evidence_refs),
            warnings=tuple(warnings),
        )


_SENSITIVE_HEADER_NAMES = (
    "cookie",
    "set-cookie",
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
)


def redact_command_arguments(argv: tuple[str, ...]) -> tuple[str, ...]:
    """Replace the value of a sensitive ``-H`` header in a command.

    An authenticated probe passes the session cookie on the command line.  The
    command *is* the evidence of what was requested, but the credential inside
    it must not be copied into the artefact, the event ledger (and therefore
    every prompt and report built from it) or any export.  The header name is
    kept so the request shape is still auditable.
    """

    redacted = list(argv)
    for index, token in enumerate(redacted):
        if token not in ("-H", "--header") or index + 1 >= len(redacted):
            continue
        name, separator, _value = str(redacted[index + 1]).partition(":")
        if separator and name.strip().lower() in _SENSITIVE_HEADER_NAMES:
            redacted[index + 1] = f"{name.strip()}: [REDACTED]"
    return tuple(redacted)


def _web_tool_result_envelope(
    *,
    run_id: str,
    asset: Asset,
    target: str,
    command: WebSurfaceProbeCommand,
    result: WebSurfaceProbeCommandResult,
    parsed: ParsedWebSurfaceResult,
    artifact: WebSurfaceArtifact | None,
    evidence_ref: EvidenceReference | None,
    failure: WebSurfaceCommandFailure | None,
    agent_context: WebAgentContextSummary | None,
) -> ToolResultEnvelope:
    observed_at = datetime.now(timezone.utc)
    output_hash = _hash_json(
        {
            "run_id": run_id,
            "asset_id": asset.asset_id,
            "tool_name": command.tool_name,
            "argv": command.argv,
            "exit_code": result.exit_code,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "artifact_hash": artifact.artifact_hash if artifact else "",
        }
    )
    artifact_refs = (_tool_artifact_ref(artifact, command=command),) if artifact is not None else ()
    resource_hints = (
        tuple(
            ToolResourceReadHint(
                uri=ref.artifact_uri,
                label=f"{command.tool_name} raw output artifact",
                reason="Web surface stdout/stderr is deferred; load a focused slice only when exact evidence is needed.",
                read_modes=ref.read_modes,
                suggested_query="Use jsonpath/grep for URL, status-code, title, technology, WAF/CDN, or nuclei template evidence.",
                max_preview_chars=8000,
            )
            for ref in artifact_refs
        )
    )
    tool_family = _web_tool_family(command.tool_name)
    return ToolResultEnvelope(
        envelope_id=f"toolenv_web_{output_hash[:20]}",
        engagement_id=agent_context.engagement_id if agent_context is not None else None,
        run_id=run_id,
        agent_role="web_asset_intelligence",
        worker_kind="web_surface",
        tool_id=command.tool_name,
        tool_family=tool_family,
        command=redact_command_arguments(tuple(command.argv))[:16],
        request_arguments={
            "asset_id": asset.asset_id,
            "asset_type": asset.asset_type.value,
            "asset_value": asset.value,
            "target": target,
            "safe_only": command.safe_only,
            "env_keys": list(command.env_keys),
        },
        status="success" if result.exit_code == 0 else "failed",
        returncode=result.exit_code,
        summary=_web_tool_summary(
            command=command,
            result=result,
            parsed=parsed,
            failure=failure,
            target=target,
        ),
        key_facts=tuple(_web_tool_key_facts(command=command, result=result, parsed=parsed, failure=failure, target=target)),
        parsed_findings_preview=tuple(
            finding.model_dump(mode="json") for finding in parsed.candidate_findings[:6]
        ),
        failure_category=failure.failure_category if failure is not None else "",
        failure_class=_web_failure_class(result=result, failure=failure),
        target_binding=_target_binding(asset),
        evidence_level="l3_candidate" if parsed.candidate_findings else ("web_asset" if evidence_ref is not None else ""),
        evidence_refs=(evidence_ref,) if evidence_ref is not None else (),
        artifact_refs=artifact_refs,
        resource_hints=resource_hints,
        observed_at=observed_at,
        valid_until=observed_at + timedelta(seconds=_web_tool_ttl_seconds(tool_family)),
        freshness=ToolResultFreshness.FRESH,
        input_hash=f"sha256:{_hash_json({'tool_name': command.tool_name, 'argv': command.argv, 'target': target})}",
        output_hash=f"sha256:{output_hash}",
        context_policy=ToolResultContextPolicy(
            lane=ToolResultContextLane.HOT,
            summary_in_prompt=True,
            facts_in_prompt=True,
            raw_body_in_prompt=False,
            cacheable=True,
            token_budget_hint=900,
            max_prompt_chars=1200,
            refresh_policy="Stage 1 Web/ASM observation is refreshable; newer same-target probes may supersede it.",
        ),
        warnings=tuple(parsed.warnings[:6]),
    )


def _tool_artifact_ref(
    artifact: WebSurfaceArtifact,
    *,
    command: WebSurfaceProbeCommand,
) -> ToolArtifactReference:
    return ToolArtifactReference(
        artifact_uri=artifact.artifact_uri,
        artifact_hash=artifact.artifact_hash,
        artifact_kind=ToolArtifactKind.STRUCTURED_JSON,
        mime_type="application/json",
        byte_count=artifact.byte_count,
        preview="",
        read_modes=("head", "tail", "range", "grep", "jsonpath"),
    )


def _web_tool_family(tool_name: str) -> str:
    normalized = tool_name.strip().lower()
    if normalized in {"httpx", "katana"}:
        return "web_surface_probe"
    if normalized == "nuclei_safe":
        return "web_safe_validation"
    if normalized in {"naabu", "nmap"}:
        return "port_service_scan"
    if normalized in {"tlsx", "wafw00f", "cdncheck"}:
        return "technology_fingerprint"
    return "web_surface_probe"


def _web_tool_ttl_seconds(tool_family: str) -> int:
    if tool_family == "web_safe_validation":
        return 1800
    if tool_family == "port_service_scan":
        return 3600
    if tool_family == "technology_fingerprint":
        return 3600
    return 1800


def _web_failure_class(
    *,
    result: WebSurfaceProbeCommandResult,
    failure: WebSurfaceCommandFailure | None,
) -> str:
    if result.exit_code == 0:
        return ""
    if result.timed_out:
        return "timeout"
    if failure is None:
        return "execution_error"
    category = failure.failure_category.lower()
    # Order matters: ``tool_misuse`` contains the substring "tool", so the old
    # ``"tool" in category`` test reported a *wrong argument name* as a missing
    # dependency (observed on a real run: ffuf_content_discovery was called with
    # ``description`` instead of ``url_template`` and the UI said "dependency
    # missing").  Match the specific causes instead of a tool-name substring.
    if "argument" in category or "misuse" in category or "schema" in category or "profile" in category:
        return "tool_misuse"
    if "missing" in category or "not_found" in category or "dependency" in category or "binary" in category:
        return "dependency_missing"
    if "target" in category or "network" in category or "unreachable" in category:
        return "target_unreachable"
    return category or "execution_error"


def _web_tool_summary(
    *,
    command: WebSurfaceProbeCommand,
    result: WebSurfaceProbeCommandResult,
    parsed: ParsedWebSurfaceResult,
    failure: WebSurfaceCommandFailure | None,
    target: str,
) -> str:
    if failure is not None:
        return _clip(
            f"{command.tool_name} failed for {target}: {failure.failure_reason}. Repair: {failure.repair_hint}",
            1200,
        )
    surface = parsed.web_surface
    parts = [
        f"{command.tool_name} completed for {target} exit={result.exit_code}",
        f"urls={len(surface.urls)}",
        f"services={len(surface.service_observations)}",
        f"technologies={len(surface.technologies)}",
        f"relations={len(parsed.relation_hints)}",
        f"screenshots={len(surface.screenshots)}",
        f"findings={len(parsed.candidate_findings)}",
    ]
    if surface.waf:
        parts.append(f"waf={surface.waf}")
    if surface.cdn:
        parts.append(f"cdn={surface.cdn}")
    return _clip("; ".join(parts), 1200)


def _web_tool_key_facts(
    *,
    command: WebSurfaceProbeCommand,
    result: WebSurfaceProbeCommandResult,
    parsed: ParsedWebSurfaceResult,
    failure: WebSurfaceCommandFailure | None,
    target: str,
) -> list[dict[str, Any]]:
    surface = parsed.web_surface
    rows: list[dict[str, Any]] = [
        {
            "type": "web_tool_execution",
            "tool": command.tool_name,
            "target": target,
            "status": "success" if result.exit_code == 0 else "failed",
            "exit_code": result.exit_code,
            "timed_out": result.timed_out,
        }
    ]
    if failure is not None:
        rows.append(
            {
                "type": "tool_exec_failure_feedback",
                "failure_class": _web_failure_class(result=result, failure=failure),
                "failure_category": failure.failure_category,
                "summary": failure.failure_reason,
                "repair_guidance": failure.repair_hint,
                "stderr_preview": failure.stderr_preview,
            }
        )
    for observation in surface.service_observations[:4]:
        rows.append(
            {
                "type": "web_service_observation",
                "url": observation.url,
                "host": observation.host,
                "port": observation.port,
                "service": observation.service,
                "status_code": observation.status_code,
                "title": observation.title,
                "technologies": list(observation.technologies[:6]),
            }
        )
    if surface.technologies:
        rows.append({"type": "technology_fingerprint", "technologies": list(surface.technologies[:8])})
    if surface.waf or surface.cdn:
        rows.append({"type": "boundary_signal", "waf": surface.waf or "", "cdn": surface.cdn or ""})
    if parsed.relation_hints:
        rows.append(
            {
                "type": "asset_relation_hints",
                "relations": [
                    {
                        "relation_type": hint.relation_type.value,
                        "to_asset_id": hint.to_asset_id,
                        "confidence": hint.confidence,
                    }
                    for hint in parsed.relation_hints[:8]
                ],
            }
        )
    if surface.screenshots:
        rows.append(
            {
                "type": "visual_evidence",
                "screenshots": [
                    {"evidence_id": ref.evidence_id, "artifact_uri": ref.artifact_uri}
                    for ref in surface.screenshots[:4]
                ],
            }
        )
    for finding in parsed.candidate_findings[:4]:
        rows.append(
            {
                "type": "web_candidate_finding",
                "finding_id": finding.finding_id,
                "title": finding.title,
                "category": finding.category,
                "severity_signal": finding.severity_signal,
                "stage_cap": finding.stage_cap,
            }
        )
    return rows[:8]


def _hash_json(value: Any) -> str:
    data = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def summarize_web_agent_context(
    agent_context: WebAgentContextSummary | Mapping[str, Any] | None,
) -> WebAgentContextSummary | None:
    """Build a compact Web Agent runtime view of the control-plane context pack.

    The context pack is planning memory: it carries scope, Knowledge, Skills,
    citations, and safety policy, but it does not replace asset approval or
    Stage 1 policy checks.
    """

    if agent_context is None:
        return None
    if isinstance(agent_context, WebAgentContextSummary):
        return agent_context
    payload = dict(agent_context)
    warnings: list[str] = []
    schema_version = str(payload.get("schema_version") or "")
    agent_role = str(payload.get("agent_role") or "")
    if schema_version and schema_version != "netsec.agent_context/1":
        warnings.append(f"unsupported Agent Context schema {schema_version}")
    if agent_role and agent_role != "web_asset_intelligence":
        warnings.append(f"Agent Context role is {agent_role}, expected web_asset_intelligence")

    safety_policy = _dict(payload.get("safety_policy"))
    guidance_policy = _dict(payload.get("guidance_policy"))
    prompt_brief = _dict(payload.get("prompt_brief"))
    tool_catalog = _dict(payload.get("tool_catalog"))
    tool_summary = _tool_catalog_summary_from_context(tool_catalog)
    warnings.extend(tool_summary["warnings"])
    return WebAgentContextSummary(
        schema_version=schema_version,
        context_fingerprint=str(payload.get("context_fingerprint") or ""),
        engagement_id=str(payload.get("engagement_id") or ""),
        agent_role=agent_role,
        current_phase=str(payload.get("current_phase") or ""),
        target_asset_ids=_target_asset_ids_from_context(payload),
        target_asset_values=_target_asset_values_from_context(payload),
        skill_names=_skill_names_from_context(payload),
        knowledge_source_ids=_knowledge_source_ids_from_context(payload),
        allowed_tool_groups=_strings(safety_policy.get("allowed_tool_groups"), limit=16),
        blocked_tool_groups=_strings(safety_policy.get("blocked_tool_groups"), limit=16),
        human_gate_points=_strings(safety_policy.get("human_gate_points"), limit=12),
        evidence_requirements=_strings(safety_policy.get("evidence_requirements"), limit=8, chars=260),
        autonomy_mode=str(guidance_policy.get("autonomy_mode") or ""),
        hard_boundaries=_strings(guidance_policy.get("hard_boundaries"), limit=8, chars=260),
        soft_constraints=_strings(guidance_policy.get("soft_constraints"), limit=10, chars=260),
        drift_signals=_strings(guidance_policy.get("drift_signals"), limit=8, chars=260),
        stall_recovery_actions=_strings(guidance_policy.get("stall_recovery_actions"), limit=8, chars=260),
        operator_override=str(guidance_policy.get("operator_override") or ""),
        tool_discovery_strategy=tool_summary["discovery_strategy"],
        callable_tool_ids=tool_summary["callable_tool_ids"],
        missing_tool_ids=tool_summary["missing_tool_ids"],
        tool_group_summaries=tool_summary["group_summaries"],
        tool_prompt_instructions=tool_summary["prompt_instructions"],
        tool_warnings=tool_summary["warnings"],
        recommended_actions=_strings(prompt_brief.get("recommended_actions"), limit=8, chars=220),
        task_prompt=_clip(prompt_brief.get("task_prompt"), 800),
        warnings=tuple(warnings),
    )


def classify_web_surface_command_failure(
    result: WebSurfaceProbeCommandResult,
    *,
    asset: Asset,
    target: str,
) -> WebSurfaceCommandFailure:
    category, hint = _web_command_failure_category(result)
    reason = result.stderr.strip() or result.stdout.strip() or f"exit_code={result.exit_code}"
    return WebSurfaceCommandFailure(
        asset_id=asset.asset_id,
        target=target,
        tool_name=result.command.tool_name,
        exit_code=result.exit_code,
        timed_out=result.timed_out,
        failure_category=category,
        failure_reason=_clip(reason, 500),
        repair_hint=hint,
        stderr_preview=_clip(result.stderr, 500),
    )


def build_web_surface_repair_plan(
    *,
    run_id: str,
    failures: Sequence[WebSurfaceCommandFailure],
    context_summary: WebAgentContextSummary | None = None,
    dry_run: bool = False,
) -> WebSurfaceRepairPlan:
    """Convert local/tool failures into a safe, resumable repair plan.

    The plan is intentionally bounded to local runtime changes, safe profile
    tuning, or operator confirmation. It must never expand scope, approve new
    assets, or enable intrusive Web templates by itself.
    """

    context_fingerprint = context_summary.context_fingerprint if context_summary is not None else None
    grouped: dict[str, list[WebSurfaceCommandFailure]] = {}
    for failure in failures:
        grouped.setdefault(failure.failure_category, []).append(failure)
    actions = tuple(
        _repair_action_from_failures(run_id=run_id, category=category, failures=tuple(grouped[category]))
        for category in sorted(grouped)
    )
    requires_user_confirmation = any(action.requires_user_confirmation for action in actions)
    auto_retry_eligible = bool(actions) and all(
        action.auto_retry_eligible and not action.requires_user_confirmation for action in actions
    )
    if not actions:
        status = "not_required"
        resume_instruction = "No repair is required; continue with assessment, handoff selection, or reporting."
    elif requires_user_confirmation:
        status = "requires_user_action"
        resume_instruction = (
            "Apply reviewed local/profile repairs, run Web tool readiness checks, then rerun web-surface:probe "
            "against the same approved asset ids."
        )
    elif auto_retry_eligible:
        status = "ready_for_agent_retry"
        resume_instruction = (
            "Agent may retry the same approved assets after applying the safe profile/runtime adjustments in this plan."
        )
    else:
        status = "needs_operator_review"
        resume_instruction = (
            "Review the structured failures before retrying; preserve the current scope and Stage 1 safe-only policy."
        )
    if dry_run and actions:
        status = "planned_only"
        resume_instruction = "Dry-run repair plan is advisory only; execute a non-dry-run probe after operator review."
    plan_seed = "|".join(
        [
            run_id,
            context_fingerprint or "",
            *(
                f"{action.failure_category}:{','.join(action.affected_asset_ids)}:{','.join(action.tool_names)}"
                for action in actions
            ),
        ]
    )
    plan_id = f"webrepair_{hashlib.sha256(plan_seed.encode('utf-8')).hexdigest()[:16]}"
    return WebSurfaceRepairPlan(
        plan_id=plan_id,
        status=status,
        context_fingerprint=context_fingerprint,
        failure_count=len(failures),
        action_count=len(actions),
        requires_user_confirmation=requires_user_confirmation,
        auto_retry_eligible=auto_retry_eligible,
        actions=actions,
        resume_instruction=resume_instruction,
        safety_notes=(
            "Repair actions may tune local tools or the Web probe profile; they do not approve assets or expand scope.",
            "Stage 1 repairs must preserve non-destructive safe-only validation and approved safe template policy.",
            "Target-side success still requires evidence references; attempted execution remains local/tool feedback.",
        ),
    )


class ParsedWebSurfaceResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    web_surface: WebSurface = Field(default_factory=WebSurface)
    relation_hints: tuple[WebSurfaceRelationHint, ...] = Field(default_factory=tuple)
    candidate_findings: tuple[CandidateFinding, ...] = Field(default_factory=tuple)
    screenshot_hints: tuple[str, ...] = Field(default_factory=tuple)
    warnings: tuple[str, ...] = Field(default_factory=tuple)


def web_probe_target(asset: Asset) -> str:
    require_asset_approved(asset)
    if asset.asset_type is AssetType.URL:
        return asset.value
    if asset.asset_type in {AssetType.ROOT_DOMAIN, AssetType.SUBDOMAIN, AssetType.IP}:
        return asset.value
    raise ContractViolation(f"asset type {asset.asset_type.value} cannot be used for Web surface probing")


def parse_web_surface_command_result(
    result: WebSurfaceProbeCommandResult,
    *,
    run_id: str,
    asset: Asset,
) -> ParsedWebSurfaceResult:
    if result.command.tool_name == "httpx":
        return parse_httpx_jsonl(result.stdout)
    if result.command.tool_name == "nuclei_safe":
        return parse_nuclei_jsonl(result.stdout, run_id=run_id, asset=asset)
    if result.command.tool_name == "wafw00f":
        return parse_wafw00f_output(result.stdout)
    if result.command.tool_name == "cdncheck":
        return parse_cdncheck_output(result.stdout)
    if result.command.tool_name == "tlsx":
        return parse_tlsx_jsonl(result.stdout)
    if result.command.tool_name == "katana":
        return parse_katana_jsonl(result.stdout)
    if result.command.tool_name == "naabu":
        return parse_naabu_jsonl(result.stdout)
    if result.command.tool_name == "nmap":
        return parse_nmap_xml(result.stdout)
    return ParsedWebSurfaceResult()


def parse_httpx_jsonl(stdout: str) -> ParsedWebSurfaceResult:
    urls: list[str] = []
    observed_paths: list[str] = []
    api_endpoints: list[str] = []
    admin_interfaces: list[str] = []
    login_interfaces: list[str] = []
    exposure_signals: list[str] = []
    technologies: list[str] = []
    cdn_values: list[str] = []
    waf_values: list[str] = []
    security_headers: dict[str, str] = {}
    services: list[str] = []
    service_observations: list[WebServiceObservation] = []
    relation_hints: list[WebSurfaceRelationHint] = []
    findings: list[CandidateFinding] = []
    screenshot_hints: list[str] = []
    warnings: list[str] = []
    for line_number, document in _iter_jsonl(stdout, "httpx", warnings):
        if not isinstance(document, dict):
            warnings.append(f"httpx JSONL line {line_number} was not an object")
            continue
        url = _first_string(document, ("url", "input", "host"))
        if url:
            normalized_url = _url_with_scheme(url, document)
            discovered_urls = [normalized_url]
            for redirect_url in _extract_redirect_targets(document, base_url=normalized_url):
                discovered_urls.append(redirect_url)
                relation_hints.append(
                    WebSurfaceRelationHint(
                        relation_type=RelationType.REDIRECTS_TO,
                        to_asset_id=_external_node_id("url", redirect_url),
                        confidence=0.85,
                    )
                )
                if _is_cross_domain(normalized_url, redirect_url):
                    exposure_signals.append(f"redirect:cross_domain:{redirect_url}")
            for discovered_url in discovered_urls:
                urls.append(discovered_url)
                classification = _classify_web_url(discovered_url)
                # URL-path classification misses API specs served at the root
                # (e.g. Spin/OpenAPI apps return application/json from "/").
                # Promote JSON responses to API endpoints so Stage 1 records a
                # candidate instead of reporting zero findings for API-only
                # targets. Only promote 2xx JSON bodies; HTML/asset responses
                # keep their existing classification.
                content_type = str(
                    document.get("content_type")
                    or document.get("content-type")
                    or document.get("contentType")
                    or ""
                ).lower()
                status_code = int(document.get("status_code") or 0)
                if (
                    not classification["api_endpoints"]
                    and "json" in content_type
                    and 200 <= status_code < 300
                ):
                    classification["api_endpoints"].append(discovered_url)
                    classification["exposure_signals"].append("api_schema_json_response")
                observed_paths.extend(classification["observed_paths"])
                api_endpoints.extend(classification["api_endpoints"])
                admin_interfaces.extend(classification["admin_interfaces"])
                login_interfaces.extend(classification["login_interfaces"])
                exposure_signals.extend(classification["exposure_signals"])
                services.append(_service_from_url(discovered_url))
                findings.extend(
                    _candidate_findings_from_web_classification(
                        source_tool="httpx",
                        url=discovered_url,
                        classification=classification,
                    )
                )
                doc_webserver = _coerce_str(document.get("webserver"))
                doc_waf = ", ".join(
                    _extract_named_values(document, ("waf", "waf_name", "waf_provider", "firewall"))
                )
                doc_headers = _security_headers_from_httpx(document)
                if doc_headers:
                    security_headers.update(doc_headers)
                findings.extend(
                    _deterministic_http_findings(
                        source_tool="httpx",
                        url=discovered_url,
                        webserver=doc_webserver,
                        waf=doc_waf,
                        security_headers=doc_headers,
                    )
                )
        tech_values = document.get("tech")
        if isinstance(tech_values, list):
            technologies.extend(str(item) for item in tech_values if str(item).strip())
        webserver = document.get("webserver")
        if isinstance(webserver, str) and webserver.strip():
            technologies.append(webserver.strip())
        title = document.get("title")
        if isinstance(title, str) and title.strip():
            # Page titles are context, not technology tokens; keep them as a
            # signal so the inventory stays a technology list (and the title is
            # still recorded on the observation).
            technologies.append(f"title:{title.strip()[:80]}")
        for favicon_value in _extract_named_values(document, ("favicon", "favicon_hash", "favicon-mmh3", "favicon_mmh3")):
            technologies.append(f"favicon:{favicon_value}")
        for cdn in _extract_named_values(document, ("cdn_name", "cdn", "cdn_provider")):
            cdn_values.append(cdn)
            technologies.append(f"cdn-provider:{cdn}")
        for waf in _extract_named_values(document, ("waf", "waf_name", "waf_provider", "firewall")):
            waf_values.append(waf)
            technologies.append(f"waf-provider:{waf}")
        asn_result = _extract_asn_targets(document)
        relation_hints.extend(asn_result.relation_hints)
        technologies.extend(asn_result.technology_tokens)
        for ip_value in _extract_ip_values(document):
            relation_hints.append(
                WebSurfaceRelationHint(
                    relation_type=RelationType.RESOLVES_TO,
                    to_asset_id=_external_node_id("ip", ip_value),
                    confidence=0.8,
                )
            )
        for cname in _extract_cname_values(document):
            relation_hints.append(
                WebSurfaceRelationHint(
                    relation_type=RelationType.CNAME_TO,
                    to_asset_id=_external_node_id("cname", cname),
                    confidence=0.8,
                )
            )
        screenshot_hints.extend(_extract_screenshot_hints(document))
        if url:
            # Per-observation tokens are canonicalised as well, so the service
            # table shows the same name/version pairs as the inventory.
            observation_technologies, _observation_signals = normalize_technology_tokens(
                (*(tech_values if isinstance(tech_values, list) else ()), webserver if isinstance(webserver, str) else "")
            )
            service_observations.append(
                _service_observation_from_url(
                    normalized_url,
                    source_tool="httpx",
                    status_code=_coerce_status_code(document),
                    title=_coerce_str(document.get("title")),
                    technologies=observation_technologies,
                )
            )
    # Canonicalise every collected token once: name/version pairs for the
    # technology inventory, and non-technology signals (title/favicon/CDN/WAF)
    # kept out of that list.
    technologies, technology_signals = normalize_technology_tokens(technologies)
    for signal, values in technology_signals.items():
        if signal == "cdn":
            cdn_values.extend(values)
        elif signal == "waf":
            waf_values.extend(values)
    return ParsedWebSurfaceResult(
        web_surface=WebSurface(
            urls=tuple(_dedupe(urls)),
            observed_paths=tuple(_dedupe(observed_paths)),
            api_endpoints=tuple(_dedupe(api_endpoints)),
            admin_interfaces=tuple(_dedupe(admin_interfaces)),
            login_interfaces=tuple(_dedupe(login_interfaces)),
            exposure_signals=tuple(_dedupe(exposure_signals)),
            technologies=tuple(technologies),
            security_headers=dict(security_headers),
            waf=", ".join(_dedupe(waf_values)) or None,
            cdn=", ".join(_dedupe(cdn_values)) or None,
            services=tuple(_dedupe(services)),
            service_observations=tuple(_dedupe_service_observations(service_observations)),
        ),
        relation_hints=tuple(_dedupe_relation_hints(relation_hints)),
        candidate_findings=tuple(_dedupe_candidate_findings(findings)),
        screenshot_hints=tuple(_dedupe(screenshot_hints)),
        warnings=tuple(warnings),
    )


def parse_nuclei_jsonl(
    stdout: str,
    *,
    run_id: str,
    asset: Asset,
) -> ParsedWebSurfaceResult:
    """Turn a nuclei run into candidate findings -- and cite nothing.

    The finding describes what the tool reported; the *evidence* for the command is the
    record the caller wrote (``_evidence_ref(run_id, asset, command, result, artifact=...)``,
    attached afterwards by ``_attach_command_evidence_to_parsed_result``).  This parser used
    to invent its own reference -- ``f"evidence_{run_id}_{asset.asset_id}_nuclei"``, with no
    digest and a hard-coded producer name -- so every nuclei finding carried a second,
    unresolvable identity, and the report published it as evidence the platform does not have
    (measured 2026-09-19: every results report cited ``…_<asset>_nuclei`` while the recorded
    evidence was ``…_nuclei_safe_<digest>``).
    """

    findings: list[CandidateFinding] = []
    warnings: list[str] = []
    for _, document in _iter_jsonl(stdout, "nuclei", warnings):
        if not isinstance(document, dict):
            continue
        info = document.get("info") if isinstance(document.get("info"), dict) else {}
        title = _coerce_str(info.get("name")) or _coerce_str(document.get("template-id")) or "Nuclei safe finding"
        template_id = _coerce_str(document.get("template-id")) or "nuclei_safe"
        tags = _nuclei_tags(info.get("tags"))
        category = _web_finding_family(template_id=template_id, title=title, tags=tags)
        severity = _coerce_str(info.get("severity")) or "unknown"
        matched_at = _coerce_str(document.get("matched-at")) or _coerce_str(document.get("host")) or asset.value
        finding_digest = hashlib.sha256(
            "\x00".join((run_id, asset.asset_id, template_id, matched_at, category)).encode("utf-8")
        ).hexdigest()[:16]
        findings.append(
            CandidateFinding(
                finding_id=f"finding_{run_id}_{category}_{finding_digest}",
                title=title,
                category=category,
                severity_signal=severity,
                stage_cap="l3_candidate",
            )
        )
    return ParsedWebSurfaceResult(candidate_findings=tuple(_dedupe_candidate_findings(findings)), warnings=tuple(warnings))


def parse_wafw00f_output(stdout: str) -> ParsedWebSurfaceResult:
    if not stdout.strip():
        return ParsedWebSurfaceResult()
    try:
        document = json.loads(stdout)
    except json.JSONDecodeError:
        detected = _best_effort_keyword(stdout, ("cloudflare", "akamai", "imperva", "sucuri", "aws", "azure"))
        # The WAF belongs to the dedicated field; it is not a technology token.
        return ParsedWebSurfaceResult(web_surface=WebSurface(waf=detected))
    waf = _extract_named_value(document, ("waf", "firewall", "detected_by", "manufacturer"))
    return ParsedWebSurfaceResult(web_surface=WebSurface(waf=waf))


def parse_cdncheck_output(stdout: str) -> ParsedWebSurfaceResult:
    if not stdout.strip():
        return ParsedWebSurfaceResult()
    warnings: list[str] = []
    cdn_values: list[str] = []
    technologies: list[str] = []
    relation_hints: list[WebSurfaceRelationHint] = []
    for _, document in _iter_jsonl(stdout, "cdncheck", warnings):
        cdn = _extract_named_value(document, ("cdn", "provider", "matched"))
        if cdn:
            cdn_values.append(cdn)
        asn_result = _extract_asn_targets(document)
        technologies.extend(asn_result.technology_tokens)
        relation_hints.extend(asn_result.relation_hints)
    if not cdn_values:
        detected = _best_effort_keyword(stdout, ("cloudflare", "akamai", "fastly", "cloudfront", "azure", "google"))
        if detected:
            cdn_values.append(detected)
    technologies, _signals = normalize_technology_tokens(technologies)
    return ParsedWebSurfaceResult(
        web_surface=WebSurface(
            cdn=", ".join(_dedupe(cdn_values)) or None,
            technologies=tuple(_dedupe(technologies)),
        ),
        relation_hints=tuple(_dedupe_relation_hints(relation_hints)),
        warnings=tuple(warnings),
    )


def parse_tlsx_jsonl(stdout: str) -> ParsedWebSurfaceResult:
    technologies: list[str] = []
    relation_hints: list[WebSurfaceRelationHint] = []
    warnings: list[str] = []
    for _, document in _iter_jsonl(stdout, "tlsx", warnings):
        issuer = _extract_named_value(document, ("issuer_cn", "issuer", "issuer_org"))
        subject = _extract_named_value(document, ("subject_cn", "subject"))
        if issuer:
            technologies.append(f"tls-issuer:{issuer}")
        if subject:
            technologies.append(f"tls-subject:{subject}")
        for certificate_name in _extract_certificate_names(document):
            technologies.append(f"tls-san:{certificate_name}")
            relation_hints.append(
                WebSurfaceRelationHint(
                    relation_type=RelationType.CERTIFICATE_NAMES,
                    to_asset_id=_external_node_id("cert-name", certificate_name),
                    confidence=0.9,
                )
            )
    return ParsedWebSurfaceResult(
        web_surface=WebSurface(technologies=tuple(_dedupe(technologies))),
        relation_hints=tuple(_dedupe_relation_hints(relation_hints)),
        warnings=tuple(warnings),
    )


def parse_katana_jsonl(stdout: str) -> ParsedWebSurfaceResult:
    urls: list[str] = []
    observed_paths: list[str] = []
    api_endpoints: list[str] = []
    admin_interfaces: list[str] = []
    login_interfaces: list[str] = []
    exposure_signals: list[str] = []
    services: list[str] = []
    service_observations: list[WebServiceObservation] = []
    findings: list[CandidateFinding] = []
    warnings: list[str] = []
    for _, document in _iter_jsonl(stdout, "katana", warnings):
        url = _first_string(document, ("request", "url", "endpoint"))
        if url:
            urls.append(url)
            services.append(_service_from_url(url))
            service_observations.append(_service_observation_from_url(url, source_tool="katana"))
            classification = _classify_web_url(url)
            observed_paths.extend(classification["observed_paths"])
            api_endpoints.extend(classification["api_endpoints"])
            admin_interfaces.extend(classification["admin_interfaces"])
            login_interfaces.extend(classification["login_interfaces"])
            exposure_signals.extend(classification["exposure_signals"])
            findings.extend(
                _candidate_findings_from_web_classification(
                    source_tool="katana",
                    url=url,
                    classification=classification,
                )
            )
    return ParsedWebSurfaceResult(
        web_surface=WebSurface(
            urls=tuple(_dedupe(urls)),
            observed_paths=tuple(_dedupe(observed_paths)),
            api_endpoints=tuple(_dedupe(api_endpoints)),
            admin_interfaces=tuple(_dedupe(admin_interfaces)),
            login_interfaces=tuple(_dedupe(login_interfaces)),
            exposure_signals=tuple(_dedupe(exposure_signals)),
            services=tuple(_dedupe(services)),
            service_observations=tuple(_dedupe_service_observations(service_observations)),
        ),
        candidate_findings=tuple(_dedupe_candidate_findings(findings)),
        warnings=tuple(warnings),
    )


def parse_naabu_jsonl(stdout: str) -> ParsedWebSurfaceResult:
    services: list[str] = []
    service_observations: list[WebServiceObservation] = []
    warnings: list[str] = []
    for line_number, document in _iter_jsonl(stdout, "naabu", warnings):
        if not isinstance(document, dict):
            warnings.append(f"naabu JSONL line {line_number} was not an object")
            continue
        host = _first_string(document, ("host", "ip", "hostname"))
        port = _coerce_port(document.get("port"))
        if not host or port is None:
            warnings.append(f"naabu JSONL line {line_number} missing host or port")
            continue
        service = _service_name_for_port(port)
        scheme = _scheme_for_service(service, port)
        services.append(service)
        service_observations.append(
            _service_observation_from_network(
                host=host,
                port=port,
                service=service,
                scheme=scheme,
                source_tool="naabu",
            )
        )
    return ParsedWebSurfaceResult(
        web_surface=WebSurface(
            services=tuple(_dedupe(services)),
            service_observations=tuple(_dedupe_service_observations(service_observations)),
        ),
        warnings=tuple(warnings),
    )


def parse_nmap_xml(stdout: str) -> ParsedWebSurfaceResult:
    if not stdout.strip():
        return ParsedWebSurfaceResult()
    try:
        root = ET.fromstring(stdout)
    except ET.ParseError as exc:
        return ParsedWebSurfaceResult(warnings=(f"nmap XML parse failed: {exc}",))
    services: list[str] = []
    technologies: list[str] = []
    service_observations: list[WebServiceObservation] = []
    for host_node in root.findall("host"):
        host = _nmap_host_label(host_node)
        if not host:
            continue
        for port_node in host_node.findall("./ports/port"):
            state_node = port_node.find("state")
            if state_node is not None and state_node.attrib.get("state") != "open":
                continue
            port = _coerce_port(port_node.attrib.get("portid"))
            if port is None:
                continue
            service_node = port_node.find("service")
            service = (
                _coerce_str(service_node.attrib.get("name")) if service_node is not None else None
            ) or _service_name_for_port(port)
            scheme = _scheme_for_service(service, port)
            technologies.extend(_nmap_technology_tokens(service_node))
            services.append(service)
            service_observations.append(
                _service_observation_from_network(
                    host=host,
                    port=port,
                    service=service,
                    scheme=scheme,
                    source_tool="nmap",
                    technologies=_nmap_technology_tokens(service_node),
                )
            )
    return ParsedWebSurfaceResult(
        web_surface=WebSurface(
            services=tuple(_dedupe(services)),
            technologies=tuple(_dedupe(technologies)),
            service_observations=tuple(_dedupe_service_observations(service_observations)),
        )
    )


def _commands_for_asset(
    asset: Asset,
    target: str,
    *,
    profile: WebSurfaceProbeProfile,
) -> Iterable[WebSurfaceProbeCommand]:
    selected = set(profile.tool_names)
    session_args = _session_header_args(profile)
    urls = _candidate_urls(target)
    host = _host_for_tools(target)
    exact_port = _exact_target_port(asset, target)
    if profile.include_httpx and _tool_enabled("httpx", selected):
        dit_model = Path.home() / ".dit" / "model.json"
        tech_detect = bool(profile.httpx_tech_detect and dit_model.is_file())
        for url in urls:
            yield WebSurfaceProbeCommand(
                tool_name="httpx",
                asset_id=asset.asset_id,
                argv=(
                    "pd-httpx",
                    "-u",
                    url,
                    "-json",
                    "-silent",
                    "-title",
                    "-td=true" if tech_detect else "-td=false",
                    "-status-code",
                    "-location",
                    "-timeout",
                    str(profile.httpx_timeout_seconds),
                    "-retries",
                    "0",
                    *session_args,
                ),
                evidence_hint=f"web-surface://{asset.asset_id}/httpx/{url}",
            )
    # No fixed-path index probing: an index root is recognised from the response
    # shape (`looks_like_directory_index`) wherever the crawl happens to reach
    # it, so the same code works on a target whose modules live under any name.
    if (
        profile.include_tlsx
        and host
        and _tool_enabled("tlsx", selected)
        and exact_port in {None, 443}
    ):
        yield WebSurfaceProbeCommand(
            tool_name="tlsx",
            asset_id=asset.asset_id,
            argv=("tlsx", "-json", "-silent"),
            stdin=f"{host}\n",
            evidence_hint=f"web-surface://{asset.asset_id}/tlsx/{host}",
        )
    if profile.include_wafw00f and _tool_enabled("wafw00f", selected):
        for url in urls[:1]:
            yield WebSurfaceProbeCommand(
                tool_name="wafw00f",
                asset_id=asset.asset_id,
                argv=("wafw00f", url, "-o", "-", "-f", "json"),
                evidence_hint=f"web-surface://{asset.asset_id}/wafw00f/{url}",
            )
    if (
        profile.include_cdncheck
        and host
        and _tool_enabled("cdncheck", selected)
        and exact_port in {None, 80, 443}
    ):
        yield WebSurfaceProbeCommand(
            tool_name="cdncheck",
            asset_id=asset.asset_id,
            argv=("cdncheck", "-i", host, "-jsonl"),
            evidence_hint=f"web-surface://{asset.asset_id}/cdncheck/{host}",
        )
    if profile.include_naabu and host and _tool_enabled("naabu", selected):
        naabu_ports = ("-port", str(exact_port)) if exact_port else ("-top-ports", "100")
        yield WebSurfaceProbeCommand(
            tool_name="naabu",
            asset_id=asset.asset_id,
            argv=("naabu", "-host", host, "-json", "-silent", *naabu_ports),
            evidence_hint=f"web-surface://{asset.asset_id}/naabu/{host}",
        )
    if profile.include_nmap and host and _tool_enabled("nmap", selected):
        nmap_ports = ("-p", str(exact_port)) if exact_port else ("--top-ports", "100")
        yield WebSurfaceProbeCommand(
            tool_name="nmap",
            asset_id=asset.asset_id,
            argv=("nmap", "-Pn", "-sV", "--version-light", *nmap_ports, "-oX", "-", host),
            evidence_hint=f"web-surface://{asset.asset_id}/nmap/{host}",
        )
    if profile.include_katana and _tool_enabled("katana", selected):
        for url in urls[:1]:
            yield WebSurfaceProbeCommand(
                tool_name="katana",
                asset_id=asset.asset_id,
                argv=("katana", "-u", url, "-jsonl", "-silent", *session_args),
                evidence_hint=f"web-surface://{asset.asset_id}/katana/{url}",
            )
    if profile.include_nuclei_safe and _tool_enabled("nuclei_safe", selected):
        for url in urls:
            yield WebSurfaceProbeCommand(
                tool_name="nuclei_safe",
                asset_id=asset.asset_id,
                argv=(
                    "nuclei",
                    "-u",
                    url,
                    "-jsonl",
                    "-silent",
                    *profile.nuclei_safe_policy.command_args(),
                    *session_args,
                ),
                evidence_hint=f"web-surface://{asset.asset_id}/nuclei-safe/{url}",
            )


def _approved_assets(assets: Sequence[Asset]) -> list[Asset]:
    approved: list[Asset] = []
    for asset in assets:
        require_asset_approved(asset)
        if asset.status is not AssetStatus.APPROVED:
            raise ContractViolation(f"asset {asset.asset_id} must be approved")
        approved.append(asset)
    return approved


def _session_header_args(profile: WebSurfaceProbeProfile) -> tuple[str, ...]:
    """``-H`` arguments carrying the authenticated session, if one is bound.

    Applied to every header-capable probe (httpx/katana/nuclei) so an
    authenticated crawl sees the same endpoint set an operator would, without
    each tool growing its own cookie logic.
    """

    args: list[str] = []
    cookies = tuple((str(name), str(value)) for name, value in profile.session_cookies if str(name).strip())
    if cookies:
        args.extend(("-H", "Cookie: " + "; ".join(f"{name}={value}" for name, value in cookies)))
    for name, value in profile.session_headers:
        header = f"{str(name).strip()}: {str(value).strip()}".strip()
        if header and header != ":":
            args.extend(("-H", header))
    return tuple(args)


def _requested_endpoints(commands: Iterable[WebSurfaceProbeCommand]) -> set[str]:
    """Endpoints a planned command actually requests.

    Derived from the argv rather than from the asset target, so a command that
    probes a specific discovered path counts for that path and nothing else.
    """

    requested: set[str] = set()
    for command in commands:
        for token in command.argv:
            canonical = canonical_endpoint(str(token))
            if canonical:
                requested.add(canonical)
    return requested


def _endpoint_closure_targets(
    target: str,
    surface: WebSurface,
    *,
    already_requested: set[str],
    limit: int,
) -> tuple[str, ...]:
    """Discovered endpoints of ``surface`` that no command has requested yet.

    The crawl output is the only source: whatever the tools actually observed
    becomes a bounded, deterministic follow-up probe list.  Cross-origin URLs
    are dropped - Stage 1 must not start walking off the approved target.
    """

    if limit <= 0:
        return ()
    origin = endpoint_origin(target)
    if not origin:
        return ()
    candidates: list[str] = []
    for value in (*surface.urls, *surface.api_endpoints, *surface.upload_endpoints):
        text = str(value or "").strip()
        if text:
            candidates.append(text)
    for value in (*surface.observed_paths, *surface.admin_interfaces, *surface.login_interfaces):
        text = str(value or "").strip()
        if not text:
            continue
        candidates.append(text if "://" in text else f"{origin}{text}")

    picked: list[str] = []
    seen: set[str] = set()
    for candidate in candidates:
        canonical = canonical_endpoint(candidate)
        if not canonical or canonical in seen or canonical in already_requested:
            continue
        if endpoint_origin(candidate) != origin:
            continue
        parsed = urlsplit(candidate)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            continue
        seen.add(canonical)
        picked.append(candidate)
        if len(picked) >= limit:
            break
    return tuple(picked)


def _endpoint_closure_commands(
    asset: Asset,
    target: str,
    *,
    surface: WebSurface,
    already_requested: set[str],
    profile: WebSurfaceProbeProfile,
    selected_tools: set[str],
) -> tuple[WebSurfaceProbeCommand, ...]:
    """Liveness/title probes for endpoints the first pass discovered only."""

    if not profile.include_httpx or not _tool_enabled("httpx", selected_tools):
        return ()
    targets = _endpoint_closure_targets(
        target,
        surface,
        already_requested=already_requested,
        limit=profile.endpoint_closure_max_targets,
    )
    return tuple(
        WebSurfaceProbeCommand(
            tool_name="httpx",
            asset_id=asset.asset_id,
            argv=(
                "pd-httpx",
                "-u",
                url,
                "-json",
                "-silent",
                "-title",
                "-td=false",
                "-status-code",
                "-location",
                "-timeout",
                str(profile.httpx_timeout_seconds),
                "-retries",
                "0",
                *_session_header_args(profile),
            ),
            evidence_hint=f"web-surface://{asset.asset_id}/httpx/{url}",
        )
        for url in targets
    )


def _surface_from_target(target: str) -> WebSurface:
    urls = _candidate_urls(target)
    services = tuple(_dedupe(_service_from_url(url) for url in urls))
    return WebSurface(
        urls=urls,
        services=services,
        service_observations=tuple(
            _service_observation_from_url(url, source_tool="target_seed") for url in urls
        ),
    )


def _candidate_urls(target: str) -> tuple[str, ...]:
    if _looks_like_url(target):
        return (target,)
    return (f"https://{target}", f"http://{target}")


# A target's "module index" is a *response shape*, not a path we can guess: a
# directory listing that links to its children.  The classifier below reads that
# shape out of whatever the crawl fetched.  There is deliberately no fixed list
# of index path names here -- naming one would only work on the target that
# happens to use it.
_INDEX_LINK_RE = re.compile(r"<a\s+[^>]*href=[\"']([^\"'>]+)[\"']", re.IGNORECASE)
_INDEX_MARKERS = ("index of /", "<title>index of", "directory listing for")


def looks_like_directory_index(body: str, *, request_path: str = "/") -> bool:
    """True when a response is a browsable listing of its children.

    Structural evidence only: a listing marker plus at least one child link that
    is deeper than the requested path.
    """

    text = str(body or "")
    if not text:
        return False
    lowered = text.lower()
    if not any(marker in lowered for marker in _INDEX_MARKERS):
        return False
    raw_base = str(request_path or "/")
    if not raw_base.startswith("/"):
        raw_base = "/" + raw_base
    if not raw_base.endswith("/"):
        raw_base += "/"
    # Keep the trailing slash so a relative href resolves *inside* this path
    # rather than replacing its last segment.
    base_url = f"http://placeholder{raw_base}"
    base_depth = len([part for part in raw_base.split("/") if part])
    for href in _INDEX_LINK_RE.findall(text):
        target = str(href).strip()
        if target.startswith(("#", "?", "mailto:", "javascript:")):
            continue
        # Resolve relative links against the requested path: a listing links to
        # its *children*, which are deeper than the path that was requested.
        resolved_path = urlsplit(urljoin(base_url, target)).path
        depth = len([part for part in resolved_path.split("/") if part])
        if depth > base_depth:
            return True
    return False


def _host_for_tools(target: str) -> str | None:
    if _looks_like_url(target):
        return urlsplit(target).hostname
    return target


def _exact_target_port(asset: Asset, target: str) -> int | None:
    """The only port an exact URL/service asset authorizes.

    A domain or IP scope may legitimately map a bounded top-port set.  An exact
    URL or service target does not: scanning its host for other ports reaches
    infrastructure the operator never approved.
    """

    if asset.asset_type is AssetType.URL:
        if not _looks_like_url(target):
            return None
        parsed = urlsplit(target)
        if parsed.port:
            return int(parsed.port)
        if parsed.scheme == "https":
            return 443
        if parsed.scheme == "http":
            return 80
        return None
    if asset.asset_type is AssetType.SERVICE:
        text = str(target or "").split("/", 1)[0]
        if ":" in text and text.count(":") == 1:
            host, port = text.rsplit(":", 1)
            if host and port.isdigit():
                return int(port)
    return None


def _looks_like_url(value: str) -> bool:
    return "://" in value


def _url_with_scheme(value: str, document: dict[str, Any]) -> str:
    if _looks_like_url(value):
        return value
    scheme = _coerce_str(document.get("scheme")) or "https"
    return f"{scheme}://{value}"


def _service_from_url(url: str) -> str:
    parsed = urlsplit(url if "://" in url else f"https://{url}")
    return parsed.scheme or "https"


def _service_observation_from_url(
    url: str,
    *,
    source_tool: str,
    status_code: int | None = None,
    title: str | None = None,
    technologies: tuple[str, ...] = (),
    evidence_refs: tuple[EvidenceReference, ...] = (),
) -> WebServiceObservation:
    parsed = urlsplit(url if "://" in url else f"https://{url}")
    scheme = parsed.scheme or "https"
    host = parsed.hostname or parsed.netloc or parsed.path
    port = parsed.port or _default_port_for_scheme(scheme)
    service = scheme
    service_id = _service_id(host=host, port=port, service=service)
    return WebServiceObservation(
        service_id=service_id,
        host=host,
        port=port,
        service=service,
        scheme=scheme,
        url=url,
        status_code=status_code,
        title=title,
        technologies=tuple(_dedupe(technologies)),
        source_tool=source_tool,
        evidence_refs=evidence_refs,
    )


def _service_observation_from_network(
    *,
    host: str,
    port: int,
    service: str,
    scheme: str | None,
    source_tool: str,
    technologies: tuple[str, ...] = (),
    evidence_refs: tuple[EvidenceReference, ...] = (),
) -> WebServiceObservation:
    service_id = _service_id(host=host, port=port, service=service)
    return WebServiceObservation(
        service_id=service_id,
        host=host,
        port=port,
        service=service,
        scheme=scheme,
        url=_url_for_network_service(host=host, port=port, scheme=scheme),
        technologies=tuple(_dedupe(technologies)),
        source_tool=source_tool,
        evidence_refs=evidence_refs,
    )


def _service_id(*, host: str, port: int | None, service: str) -> str:
    # The endpoint is the identity; the protocol is an attribute.  Including the service name
    # meant the same host:port seen twice -- once as a port scan's guess ("jetdirect"), once as an
    # HTTP probe's observation ("http") -- became two ids, i.e. one port presented as two services
    # ``service`` stays in the signature so callers keep naming what they saw.
    del service
    value = f"{host.lower()}:{port or 'unknown'}"
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:20]
    return f"websvc_{digest}"


def _default_port_for_scheme(scheme: str) -> int | None:
    if scheme == "http":
        return 80
    if scheme == "https":
        return 443
    return None


def _url_for_network_service(*, host: str, port: int, scheme: str | None) -> str | None:
    if scheme is None:
        return None
    default_port = _default_port_for_scheme(scheme)
    suffix = "" if default_port == port else f":{port}"
    return f"{scheme}://{host}{suffix}"


def _scheme_for_service(service: str, port: int) -> str | None:
    normalized = service.lower()
    if normalized in {"https", "ssl/http", "https-alt"} or port in {443, 8443, 9443}:
        return "https"
    if normalized in {"http", "http-proxy", "http-alt"} or port in {80, 8080, 8000, 8888}:
        return "http"
    return None


def _service_name_for_port(port: int) -> str:
    if port in {443, 8443, 9443}:
        return "https"
    if port in {80, 8080, 8000, 8888}:
        return "http"
    if port == 22:
        return "ssh"
    if port == 25:
        return "smtp"
    if port in {53, 853}:
        return "dns"
    if port in {110, 995}:
        return "pop3"
    if port in {143, 993}:
        return "imap"
    if port == 445:
        return "smb"
    if port == 3389:
        return "rdp"
    return f"tcp/{port}"


def _coerce_port(value: object) -> int | None:
    if isinstance(value, int):
        return value if 1 <= value <= 65535 else None
    if isinstance(value, str) and value.isdigit():
        parsed = int(value)
        return parsed if 1 <= parsed <= 65535 else None
    return None


def _nmap_host_label(host_node: ET.Element) -> str | None:
    for address_node in host_node.findall("address"):
        address = _coerce_str(address_node.attrib.get("addr"))
        if address:
            return address
    hostname_node = host_node.find("./hostnames/hostname")
    if hostname_node is not None:
        return _coerce_str(hostname_node.attrib.get("name"))
    return None


def _nmap_technology_tokens(service_node: ET.Element | None) -> tuple[str, ...]:
    if service_node is None:
        return ()
    tokens: list[str] = []
    for key, prefix in (
        ("product", "product"),
        ("version", "version"),
        ("extrainfo", "extrainfo"),
        ("ostype", "ostype"),
    ):
        value = _coerce_str(service_node.attrib.get(key))
        if value:
            tokens.append(f"nmap-{prefix}:{value}")
    return tuple(_dedupe(tokens))


def _coerce_status_code(document: dict[str, Any]) -> int | None:
    for key in ("status_code", "status-code", "status"):
        value = document.get(key)
        if isinstance(value, int):
            return value
        if isinstance(value, str) and value.isdigit():
            return int(value)
    return None


def _materialize_screenshot_hints(
    parsed: ParsedWebSurfaceResult,
    *,
    run_id: str,
    asset: Asset,
    source_tool: str,
) -> ParsedWebSurfaceResult:
    if not parsed.screenshot_hints:
        return parsed
    screenshot_refs = tuple(
        _screenshot_evidence_ref(run_id=run_id, asset=asset, source_tool=source_tool, artifact_uri=hint)
        for hint in parsed.screenshot_hints
    )
    surface = parsed.web_surface.model_copy(
        update={
            "screenshots": tuple(
                _dedupe_evidence_refs((*parsed.web_surface.screenshots, *screenshot_refs))
            )
        }
    )
    return parsed.model_copy(update={"web_surface": surface})


def _attach_command_evidence_to_parsed_result(
    parsed: ParsedWebSurfaceResult,
    evidence_ref: EvidenceReference | None,
) -> ParsedWebSurfaceResult:
    if evidence_ref is None:
        return parsed
    surface = _attach_evidence_to_service_observations(parsed.web_surface, evidence_ref)
    findings = tuple(_attach_evidence_to_candidate_findings(parsed.candidate_findings, evidence_ref))
    relation_hints = tuple(_attach_evidence_to_relation_hints(parsed.relation_hints, evidence_ref))
    return parsed.model_copy(
        update={
            "web_surface": surface,
            "candidate_findings": findings,
            "relation_hints": relation_hints,
        }
    )


def _attach_evidence_to_candidate_findings(
    findings: Iterable[CandidateFinding],
    evidence_ref: EvidenceReference,
) -> list[CandidateFinding]:
    enriched: list[CandidateFinding] = []
    for finding in findings:
        enriched.append(
            finding.model_copy(
                update={
                    "evidence_refs": tuple(
                        _dedupe_evidence_refs((*finding.evidence_refs, evidence_ref))
                    )
                }
            )
        )
    return enriched


def _attach_evidence_to_relation_hints(
    hints: Iterable[WebSurfaceRelationHint],
    evidence_ref: EvidenceReference,
) -> list[WebSurfaceRelationHint]:
    enriched: list[WebSurfaceRelationHint] = []
    for hint in hints:
        enriched.append(
            hint.model_copy(
                update={
                    "evidence_refs": tuple(_dedupe_evidence_refs((*hint.evidence_refs, evidence_ref)))
                }
            )
        )
    return enriched


def _relations_from_hints(
    asset: Asset,
    hints: Iterable[WebSurfaceRelationHint],
) -> tuple[AssetRelation, ...]:
    relations: list[AssetRelation] = []
    for hint in hints:
        relations.append(
            AssetRelation(
                relation_id=_relation_id(asset.asset_id, hint.relation_type, hint.to_asset_id),
                from_asset_id=asset.asset_id,
                to_asset_id=hint.to_asset_id,
                relation_type=hint.relation_type,
                confidence=hint.confidence if not hint.evidence_refs else max(hint.confidence, 0.9),
                evidence_refs=hint.evidence_refs,
            )
        )
    return tuple(_dedupe_relations(relations))


def _relation_id(from_asset_id: str, relation_type: RelationType, to_asset_id: str) -> str:
    relation_key = f"{from_asset_id}:{to_asset_id}:{relation_type.value}"
    digest = hashlib.sha256(relation_key.encode("utf-8")).hexdigest()[:20]
    return f"rel_{digest}"


def _external_node_id(prefix: str, value: str) -> str:
    normalized = " ".join(value.strip().split()).lower()
    return f"{prefix}:{normalized}"


def _screenshot_evidence_ref(
    *,
    run_id: str,
    asset: Asset,
    source_tool: str,
    artifact_uri: str,
) -> EvidenceReference:
    digest = hashlib.sha256(
        "\x00".join((run_id, asset.asset_id, source_tool, artifact_uri)).encode("utf-8")
    ).hexdigest()[:16]
    return EvidenceReference(
        evidence_id=f"evidence_{run_id}_{asset.asset_id}_{source_tool}_screenshot_{digest}",
        stage=EvidenceStage.WEB_ASSET,
        target_binding=_target_binding(asset),
        artifact_uri=artifact_uri,
        evidence_type=EvidenceType.SCREENSHOT,
        confidence=0.8,
    )


def _extract_redirect_targets(document: dict[str, Any], *, base_url: str) -> tuple[str, ...]:
    targets: list[str] = []
    for key in ("final_url", "final-url", "location", "redirect", "redirect_url"):
        for value in _extract_string_values(document.get(key)):
            target = _absolute_url(value, base_url=base_url)
            if target and target != base_url:
                targets.append(target)
    for key in ("chain", "redirect_chain", "redirects"):
        for value in _extract_string_values(document.get(key)):
            target = _absolute_url(value, base_url=base_url)
            if target and target != base_url:
                targets.append(target)
    return tuple(_dedupe(targets))


# File-ish suffixes mark a relative reference, not a bare hostname: ``Location:
# login.php`` used to be turned into ``http://login.php`` because "has a dot"
# was read as "is a host".
_BARE_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$", re.IGNORECASE)

_RELATIVE_PATH_SUFFIXES = (
    ".php",
    ".html",
    ".htm",
    ".asp",
    ".aspx",
    ".jsp",
    ".txt",
    ".json",
    ".xml",
    ".js",
    ".css",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".zip",
    ".pdf",
)


def _looks_like_bare_host(value: str) -> bool:
    """True for a host-like token (``example.com``, ``api.example.com:8443``)."""

    candidate = value.strip()
    if not candidate or "/" in candidate or " " in candidate or candidate.startswith((".", "-")):
        return False
    if candidate.lower().endswith(_RELATIVE_PATH_SUFFIXES):
        return False
    host = candidate.split(":", 1)[0]
    if not host or "." not in host:
        return False
    return bool(_BARE_HOST_RE.fullmatch(host))


def _absolute_url(value: str, *, base_url: str) -> str | None:
    candidate = value.strip()
    if not candidate:
        return None
    base_text = base_url if "://" in base_url else f"https://{base_url}"
    base = urlsplit(base_text)
    if candidate.startswith("//"):
        return f"{base.scheme or 'https'}:{candidate}"
    if candidate.startswith("/"):
        if not base.netloc:
            return None
        return f"{base.scheme or 'https'}://{base.netloc}{candidate}"
    if "://" in candidate:
        return candidate
    if _looks_like_bare_host(candidate):
        # A redirect to another host arrives as a bare hostname.
        return f"{base.scheme or 'https'}://{candidate}"
    if base.netloc:
        # Anything else is a relative reference and must be resolved against the
        # page it came from, not glued onto a bare scheme.
        resolved = urljoin(base_text, candidate)
        return resolved if resolved.startswith(("http://", "https://")) else None
    return None


def _host_from_url(value: str) -> str | None:
    parsed = urlsplit(value if "://" in value else f"https://{value}")
    return parsed.hostname


def _is_cross_domain(source_url: str, target_url: str) -> bool:
    source_host = (_host_from_url(source_url) or "").lower()
    target_host = (_host_from_url(target_url) or "").lower()
    return bool(source_host and target_host and source_host != target_host)


def _extract_ip_values(document: Mapping[str, Any]) -> tuple[str, ...]:
    values: list[str] = []
    for key in ("a", "aaaa", "ip", "ips", "host_ip", "host_ips"):
        values.extend(_extract_string_values(document.get(key)))
    return tuple(_dedupe(value for value in values if _looks_like_ip_literal(value)))


def _extract_cname_values(document: Mapping[str, Any]) -> tuple[str, ...]:
    values: list[str] = []
    for key in ("cname", "cnames", "cname_chain", "cname-chain"):
        values.extend(_extract_string_values(document.get(key)))
    return tuple(_dedupe(_normalize_dns_name(value) for value in values if _normalize_dns_name(value)))


def _extract_certificate_names(document: object) -> tuple[str, ...]:
    values: list[str] = []
    if isinstance(document, Mapping):
        for key in (
            "san",
            "sans",
            "dns_names",
            "dns_names_san",
            "subject_an",
            "subject_alt_names",
            "subject_alt_name",
            "certificate_names",
        ):
            values.extend(_extract_string_values(document.get(key)))
        for key in ("tls", "certificate", "cert", "ssl"):
            values.extend(_extract_certificate_names(document.get(key)))
    elif isinstance(document, Sequence) and not isinstance(document, (str, bytes, bytearray)):
        for item in document:
            values.extend(_extract_certificate_names(item))
    return tuple(_dedupe(_normalize_dns_name(value) for value in values if _normalize_dns_name(value)))


def _extract_asn_targets(document: object) -> ExtractedAsnSignals:
    values: list[tuple[str | None, str | None]] = []
    _collect_asn_values(document, values)
    relation_hints: list[WebSurfaceRelationHint] = []
    technology_tokens: list[str] = []
    for number, org in values:
        normalized_number = _normalize_asn_number(number)
        normalized_org = _normalize_asn_org(org)
        if normalized_number:
            to_asset_id = _external_node_id("asn", normalized_number)
            technology_tokens.append(f"asn:{normalized_number}")
        elif normalized_org:
            to_asset_id = _external_node_id("asn-org", normalized_org)
        else:
            continue
        if normalized_org:
            technology_tokens.append(f"asn-org:{normalized_org}")
        relation_hints.append(
            WebSurfaceRelationHint(
                relation_type=RelationType.BELONGS_TO_ASN,
                to_asset_id=to_asset_id,
                confidence=0.75,
            )
        )
    return ExtractedAsnSignals(
        relation_hints=tuple(_dedupe_relation_hints(relation_hints)),
        technology_tokens=tuple(_dedupe(technology_tokens)),
    )


def _collect_asn_values(document: object, values: list[tuple[str | None, str | None]]) -> None:
    if isinstance(document, Mapping):
        asn_number = _first_string(document, ("asn", "asn_number", "asn_num", "number"))
        asn_org = _first_string(document, ("asn_org", "as_org", "org", "organization", "provider"))
        if asn_number or asn_org:
            values.append((asn_number, asn_org))
        for key in ("asn", "as", "autonomous_system", "network", "cdn"):
            nested = document.get(key)
            if nested is not document:
                _collect_asn_values(nested, values)
    elif isinstance(document, Sequence) and not isinstance(document, (str, bytes, bytearray)):
        for item in document:
            _collect_asn_values(item, values)


def _extract_screenshot_hints(document: Mapping[str, Any]) -> tuple[str, ...]:
    values: list[str] = []
    for key in ("screenshot_path", "screenshot", "screenshot_file", "stored_response_path", "response_path"):
        values.extend(_extract_string_values(document.get(key)))
    return tuple(_dedupe(value for value in values if _looks_like_artifact_hint(value)))


def _extract_named_values(document: object, keys: tuple[str, ...]) -> tuple[str, ...]:
    values: list[str] = []
    if isinstance(document, Mapping):
        for key in keys:
            values.extend(_extract_string_values(document.get(key)))
        for nested in document.values():
            values.extend(_extract_named_values(nested, keys))
    elif isinstance(document, Sequence) and not isinstance(document, (str, bytes, bytearray)):
        for item in document:
            values.extend(_extract_named_values(item, keys))
    return tuple(_dedupe(values))


def _extract_string_values(value: object) -> list[str]:
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return [str(value)]
    if isinstance(value, Mapping):
        values: list[str] = []
        for nested in value.values():
            values.extend(_extract_string_values(nested))
        return values
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        values: list[str] = []
        for item in value:
            values.extend(_extract_string_values(item))
        return values
    return []


def _normalize_dns_name(value: str) -> str | None:
    normalized = value.strip().strip(".").lower()
    if normalized.startswith("*."):
        normalized = normalized[2:]
    if not normalized or " " in normalized or "." not in normalized:
        return None
    if "@" in normalized or "/" in normalized:
        return None
    return normalized


def _normalize_asn_number(value: str | None) -> str | None:
    if not value:
        return None
    cleaned = value.strip().upper().replace("ASN", "AS")
    digits = "".join(char for char in cleaned if char.isdigit())
    if not digits:
        return None
    return f"AS{digits}"


def _normalize_asn_org(value: str | None) -> str | None:
    if not value:
        return None
    cleaned = " ".join(value.strip().split())
    return cleaned[:120] or None


def _looks_like_ip_literal(value: str) -> bool:
    cleaned = value.strip().strip("[]")
    if not cleaned:
        return False
    if ":" in cleaned:
        return all(part == "" or all(char in "0123456789abcdefABCDEF" for char in part) for part in cleaned.split(":"))
    parts = cleaned.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(part) <= 255 for part in parts)
    except ValueError:
        return False


def _looks_like_artifact_hint(value: str) -> bool:
    lowered = value.strip().lower()
    if not lowered:
        return False
    return (
        lowered.startswith(("http://", "https://", "file:", "artifact:", "web-surface://"))
        or any(lowered.endswith(suffix) for suffix in (".png", ".jpg", ".jpeg", ".webp", ".html", ".mhtml"))
        or "/" in lowered
        or "\\" in lowered
    )


def _candidate_findings_from_web_classification(
    *,
    source_tool: str,
    url: str,
    classification: Mapping[str, Sequence[str]],
) -> tuple[CandidateFinding, ...]:
    families: list[tuple[str, str, str]] = []
    lowered = url.lower()
    if url in classification.get("admin_interfaces", ()):
        families.append(("admin-interface", "Exposed admin or management interface", "info"))
    if url in classification.get("login_interfaces", ()):
        families.append(("login-interface", "Login or SSO interface discovered", "info"))
    if url in classification.get("api_endpoints", ()):
        title = "API schema endpoint discovered" if _looks_like_api_schema_url(url) else "API endpoint discovered"
        category = "api-schema-exposed" if _looks_like_api_schema_url(url) else "api-endpoint"
        families.append((category, title, "info"))
    if url in classification.get("exposure_signals", ()) or any(signal.endswith(url) for signal in classification.get("exposure_signals", ())):
        families.append((_web_exposure_family_for_url(lowered), "Potential Web exposure signal", "low"))
    if _looks_like_cloud_storage_url(url):
        families.append(("cloud-storage-exposure", "Cloud object storage endpoint discovered", "low"))
    return tuple(
        _candidate_finding(
            source_tool=source_tool,
            url=url,
            category=category,
            title=title,
            severity=severity,
        )
        for category, title, severity in _dedupe_candidate_family_tuples(families)
    )


def _candidate_finding(
    *,
    source_tool: str,
    url: str,
    category: str,
    title: str,
    severity: str,
) -> CandidateFinding:
    digest = hashlib.sha256("\x00".join((source_tool, url, category)).encode("utf-8")).hexdigest()[:16]
    return CandidateFinding(
        finding_id=f"finding_{source_tool}_{category}_{digest}",
        title=f"{title}: {url}",
        category=category,
        severity_signal=severity,
        stage_cap="l3_candidate",
    )


_MISSING_SECURITY_HEADER_KEYS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
)


def _security_headers_from_httpx(document: dict[str, Any]) -> dict[str, str]:
    """Extract the security-relevant response headers from one httpx JSONL doc."""
    header = document.get("header") if isinstance(document, dict) else None
    if not isinstance(header, dict):
        return {}
    out: dict[str, str] = {}
    for key in _MISSING_SECURITY_HEADER_KEYS:
        value = header.get(key)
        if isinstance(value, str) and value.strip():
            out[key] = value.strip()
    return out


def _deterministic_http_findings(
    *,
    source_tool: str,
    url: str,
    webserver: str,
    waf: str,
    security_headers: Mapping[str, str],
) -> tuple[CandidateFinding, ...]:
    """Deterministic coverage-floor findings from httpx fingerprint/headers.

    Version disclosure, WAF presence and missing security headers must not
    depend on the LLM; they are produced deterministically from the probe
    output (V2-D C2 fixes technology_waf/web_surface finding regression).
    """
    findings: list[CandidateFinding] = []
    if webserver:
        findings.append(
            _candidate_finding(
                source_tool=source_tool,
                url=url,
                category="technology-disclosure",
                title=f"Web server disclosure: {webserver}",
                severity="info",
            )
        )
    if waf:
        findings.append(
            _candidate_finding(
                source_tool=source_tool,
                url=url,
                category="waf-detected",
                title=f"WAF/CDN detected: {waf}",
                severity="info",
            )
        )
    # Missing security headers are left to the nuclei_safe detector so the
    # deterministic httpx pass does not duplicate that finding when both run.
    return tuple(findings)


def _dedupe_candidate_family_tuples(values: Iterable[tuple[str, str, str]]) -> list[tuple[str, str, str]]:
    by_category: dict[str, tuple[str, str, str]] = {}
    for category, title, severity in values:
        by_category.setdefault(category, (category, title, severity))
    return [by_category[key] for key in sorted(by_category)]


def _web_exposure_family_for_url(lowered_url: str) -> str:
    if "/.env" in lowered_url or "/config" in lowered_url or ".ini" in lowered_url:
        return "exposed-config"
    if "/.git" in lowered_url:
        return "exposed-vcs"
    if "/backup" in lowered_url or lowered_url.endswith((".bak", ".sql", ".zip", ".tar", ".gz")):
        return "exposed-backup"
    if "/debug" in lowered_url or "/actuator" in lowered_url or "/server-status" in lowered_url or "/phpinfo" in lowered_url:
        return "debug-interface"
    return "web-exposure-signal"


def _looks_like_api_schema_url(url: str) -> bool:
    lowered = url.lower()
    return any(
        marker in lowered
        for marker in (
            "/swagger",
            "/openapi",
            "/api-docs",
            "/graphql/schema",
            "/graphql",
            "openapi.json",
            "swagger.json",
            "swagger.yaml",
            "openapi.yaml",
        )
    )


def _looks_like_cloud_storage_url(url: str) -> bool:
    lowered = url.lower()
    return any(
        marker in lowered
        for marker in (
            "s3.amazonaws.com",
            ".s3.",
            "blob.core.windows.net",
            "storage.googleapis.com",
            "firebaseio.com",
            "supabase.co",
            "digitaloceanspaces.com",
        )
    )


def _nuclei_tags(value: object) -> tuple[str, ...]:
    if isinstance(value, str):
        return tuple(_dedupe(part for part in value.replace(";", ",").split(",") if part.strip()))
    return tuple(_dedupe(_extract_string_values(value)))


def _web_finding_family(*, template_id: str, title: str, tags: Sequence[str]) -> str:
    haystack = " ".join([template_id, title, *tags]).lower()
    if "cors" in haystack:
        return "cors-misconfiguration"
    if "open-redirect" in haystack or "redirect" in haystack:
        return "open-redirect-signal"
    if "takeover" in haystack or "dangling" in haystack:
        return "takeover-signal"
    if "missing" in haystack and "header" in haystack:
        return "missing-security-headers"
    if "header" in haystack and ("security" in haystack or "misconfig" in haystack):
        return "security-header-misconfiguration"
    if any(token in haystack for token in ("s3", "bucket", "blob", "cloud", "firebase", "storage")):
        return "cloud-exposure"
    if any(token in haystack for token in ("panel", "admin", "dashboard", "console", "login")):
        return "exposed-panel"
    if any(token in haystack for token in ("env", "config", "secret", "credential")):
        return "exposed-config"
    if any(token in haystack for token in ("backup", "dump", "sql", "archive")):
        return "exposed-backup"
    if any(token in haystack for token in ("graphql", "swagger", "openapi", "api-doc")):
        return "api-schema-exposed"
    return _safe_path_part(template_id.lower().replace("_", "-")) or "nuclei-safe-signal"


def _attach_evidence_to_service_observations(
    surface: WebSurface,
    evidence_ref: EvidenceReference | None,
) -> WebSurface:
    if evidence_ref is None or not surface.service_observations:
        return surface
    observations = tuple(
        observation.model_copy(
            update={"evidence_refs": tuple(_dedupe_evidence_refs((*observation.evidence_refs, evidence_ref)))}
        )
        for observation in surface.service_observations
    )
    return surface.model_copy(update={"service_observations": observations})


def _relations_for_asset_surface(asset: Asset, surface: WebSurface) -> tuple[AssetRelation, ...]:
    relations: list[AssetRelation] = []
    for observation in surface.service_observations:
        relations.append(
            AssetRelation(
                relation_id=_relation_id(asset.asset_id, RelationType.HOSTS_SERVICE, observation.service_id),
                from_asset_id=asset.asset_id,
                to_asset_id=observation.service_id,
                relation_type=RelationType.HOSTS_SERVICE,
                confidence=0.6 if not observation.evidence_refs else 0.95,
                evidence_refs=observation.evidence_refs,
            )
        )
    return tuple(_dedupe_relations(relations))


def _tool_enabled(tool_name: str, selected: set[str]) -> bool:
    return not selected or tool_name in selected


def _evidence_ref(
    run_id: str,
    asset: Asset,
    command: WebSurfaceProbeCommand,
    result: WebSurfaceProbeCommandResult,
    *,
    artifact: WebSurfaceArtifact | None = None,
) -> EvidenceReference:
    digest = hashlib.sha256("\x00".join(command.argv).encode("utf-8")).hexdigest()[:12]
    return EvidenceReference(
        evidence_id=f"evidence_{run_id}_{asset.asset_id}_{command.tool_name}_{digest}",
        stage=EvidenceStage.WEB_ASSET,
        target_binding=_target_binding(asset),
        artifact_uri=artifact.artifact_uri
        if artifact
        else command.evidence_hint or f"web-surface://{run_id}/{asset.asset_id}/{command.tool_name}",
        artifact_hash=artifact.artifact_hash if artifact else None,
        evidence_type=EvidenceType.RAW_OUTPUT,
        confidence=1.0 if result.exit_code == 0 else 0.5,
    )


def _target_binding(asset: Asset) -> TargetBinding:
    if asset.asset_type is AssetType.URL:
        return TargetBinding(asset_id=asset.asset_id, url=asset.value)
    if asset.asset_type is AssetType.IP:
        return TargetBinding(asset_id=asset.asset_id, ip=asset.value)
    return TargetBinding(asset_id=asset.asset_id, domain=asset.value)


def _merge_web_surfaces(surfaces: Iterable[WebSurface]) -> WebSurface:
    urls: list[str] = []
    observed_paths: list[str] = []
    api_endpoints: list[str] = []
    admin_interfaces: list[str] = []
    login_interfaces: list[str] = []
    exposure_signals: list[str] = []
    technologies: list[str] = []
    services: list[str] = []
    service_observations: list[WebServiceObservation] = []
    screenshots: list[EvidenceReference] = []
    waf_values: list[str] = []
    cdn_values: list[str] = []
    for surface in surfaces:
        urls.extend(surface.urls)
        observed_paths.extend(surface.observed_paths)
        api_endpoints.extend(surface.api_endpoints)
        admin_interfaces.extend(surface.admin_interfaces)
        login_interfaces.extend(surface.login_interfaces)
        exposure_signals.extend(surface.exposure_signals)
        technologies.extend(surface.technologies)
        services.extend(surface.services)
        service_observations.extend(surface.service_observations)
        screenshots.extend(surface.screenshots)
        if surface.waf:
            waf_values.append(surface.waf)
        if surface.cdn:
            cdn_values.append(surface.cdn)
    return WebSurface(
        urls=tuple(_dedupe(urls)),
        observed_paths=tuple(_dedupe(observed_paths)),
        api_endpoints=tuple(_dedupe(api_endpoints)),
        admin_interfaces=tuple(_dedupe(admin_interfaces)),
        login_interfaces=tuple(_dedupe(login_interfaces)),
        exposure_signals=tuple(_dedupe(exposure_signals)),
        technologies=tuple(_dedupe(technologies)),
        waf=", ".join(_dedupe(waf_values)) or None,
        cdn=", ".join(_dedupe(cdn_values)) or None,
        services=tuple(_dedupe(services)),
        service_observations=tuple(_dedupe_service_observations(service_observations)),
        screenshots=tuple(_dedupe_evidence_refs(screenshots)),
    )


def _classify_web_url(url: str) -> dict[str, list[str]]:
    parsed = urlsplit(url if "://" in url else f"https://placeholder.local{url if url.startswith('/') else '/' + url}")
    path = parsed.path or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    observed = f"{path}{query}"
    lowered = observed.lower()
    classification: dict[str, list[str]] = {
        "observed_paths": [observed],
        "api_endpoints": [],
        "admin_interfaces": [],
        "login_interfaces": [],
        "exposure_signals": [],
    }
    if _matches_any(
        lowered,
        (
            "/api",
            "/graphql",
            "/swagger",
            "/openapi",
            "/api-docs",
            "/v1/",
            "/v2/",
            "/rest/",
            "/rpc/",
            ".json",
            ".yaml",
            ".yml",
        ),
    ):
        classification["api_endpoints"].append(url)
    if _matches_any(
        lowered,
        (
            "/admin",
            "/administrator",
            "/wp-admin",
            "/console",
            "/manager",
            "/dashboard",
            "/backend",
            "/cms",
            "/control",
        ),
    ):
        classification["admin_interfaces"].append(url)
    if _matches_any(
        lowered,
        (
            "/login",
            "/signin",
            "/sign-in",
            "/auth",
            "/sso",
            "/oauth",
            "/session",
        ),
    ):
        classification["login_interfaces"].append(url)
    if _matches_any(
        lowered,
        (
            "/.env",
            "/.git",
            "/config",
            "/backup",
            ".bak",
            ".zip",
            ".tar",
            ".gz",
            ".sql",
            "/debug",
            "/actuator",
            "/server-status",
            "/phpinfo",
            "/.aws/credentials",
        ),
    ):
        classification["exposure_signals"].append(url)
    if _looks_like_cloud_storage_url(url):
        classification["exposure_signals"].append(url)
    return classification


def _matches_any(value: str, needles: tuple[str, ...]) -> bool:
    return any(needle in value for needle in needles)


def _run_worker_report(
    *,
    asset_results: tuple[WebSurfaceProbeAssetResult, ...],
    context_summary: WebAgentContextSummary | None,
    warnings: tuple[str, ...],
    truncated: bool,
) -> WebAgentWorkerReport:
    planned = sum(len(result.planned_commands) for result in asset_results)
    executed = sum(len(result.command_results) for result in asset_results)
    failures = sum(len(result.command_failures) for result in asset_results)
    findings = sum(len(result.candidate_findings) for result in asset_results)
    evidence_refs = sum(len(result.evidence_refs) for result in asset_results)
    status = "succeeded"
    next_steps: list[str] = []
    if not asset_results:
        status = "blocked"
        next_steps.append("Approve at least one in-scope asset before Web surface probing.")
    elif failures or warnings or truncated:
        status = "degraded"
    if failures:
        next_steps.append("Review structured command_failures before retrying or enabling additional tools.")
    if context_summary is None:
        next_steps.append("Load an Agent Context Pack before autonomous Web worker execution.")
    elif context_summary.missing_tool_ids:
        next_steps.append(
            "Resolve missing Agent-visible Web/Kali tools before expecting full coverage: "
            + ", ".join(context_summary.missing_tool_ids[:6])
        )
    return WebAgentWorkerReport(
        worker_name="web_surface_probe",
        status=status,
        context_fingerprint=context_summary.context_fingerprint if context_summary is not None else None,
        planned_command_count=planned,
        executed_command_count=executed,
        failure_count=failures,
        warning_count=len(warnings) + sum(len(result.warnings) for result in asset_results),
        finding_count=findings,
        evidence_ref_count=evidence_refs,
        recommended_next_steps=tuple(_dedupe(next_steps)),
    )


def _asset_worker_report(
    *,
    asset_id: str,
    context_summary: WebAgentContextSummary | None,
    planned_command_count: int,
    executed_command_count: int,
    failure_count: int,
    warning_count: int,
    finding_count: int,
    evidence_ref_count: int,
) -> WebAgentWorkerReport:
    status = "succeeded"
    next_steps: list[str] = []
    if failure_count:
        status = "degraded"
        next_steps.append("Repair local tool/runtime issue or reduce the tool profile before retrying this asset.")
    elif planned_command_count and executed_command_count == 0:
        status = "planned"
    if warning_count:
        status = "degraded" if status == "succeeded" else status
    return WebAgentWorkerReport(
        worker_name="web_surface_asset_probe",
        status=status,
        asset_id=asset_id,
        context_fingerprint=context_summary.context_fingerprint if context_summary is not None else None,
        planned_command_count=planned_command_count,
        executed_command_count=executed_command_count,
        failure_count=failure_count,
        warning_count=warning_count,
        finding_count=finding_count,
        evidence_ref_count=evidence_ref_count,
        recommended_next_steps=tuple(_dedupe(next_steps)),
    )


def _attach_repair_actions_to_asset_results(
    asset_results: tuple[WebSurfaceProbeAssetResult, ...],
    repair_plan: WebSurfaceRepairPlan | None,
) -> tuple[WebSurfaceProbeAssetResult, ...]:
    if repair_plan is None or not repair_plan.actions:
        return asset_results
    actions_by_asset: dict[str, list[WebSurfaceRepairAction]] = {}
    for action in repair_plan.actions:
        for asset_id in action.affected_asset_ids:
            actions_by_asset.setdefault(asset_id, []).append(action)
    return tuple(
        result.model_copy(update={"repair_actions": tuple(actions_by_asset.get(result.asset_id, ()))})
        for result in asset_results
    )


def _repair_action_from_failures(
    *,
    run_id: str,
    category: str,
    failures: tuple[WebSurfaceCommandFailure, ...],
) -> WebSurfaceRepairAction:
    guidance = _repair_guidance_for_category(category)
    affected_asset_ids = tuple(_dedupe(failure.asset_id for failure in failures))
    affected_targets = tuple(_dedupe(failure.target for failure in failures))
    tool_names = tuple(_dedupe(failure.tool_name for failure in failures))
    seed = "|".join([run_id, category, *affected_asset_ids, *tool_names])
    action_id = f"repair_action_{hashlib.sha256(seed.encode('utf-8')).hexdigest()[:16]}"
    return WebSurfaceRepairAction(
        action_id=action_id,
        failure_category=category,
        action_type=guidance["action_type"],
        title=guidance["title"],
        affected_asset_ids=affected_asset_ids,
        affected_targets=affected_targets,
        tool_names=tool_names,
        operator_action=guidance["operator_action"],
        agent_instruction=guidance["agent_instruction"],
        safety_level=guidance["safety_level"],
        requires_user_confirmation=guidance["requires_user_confirmation"],
        auto_retry_eligible=guidance["auto_retry_eligible"],
        retry_after_action=guidance["retry_after_action"],
        suggested_profile_updates=guidance["suggested_profile_updates"],
        suggested_readiness_checks=guidance["suggested_readiness_checks"],
    )


def _repair_guidance_for_category(category: str) -> dict[str, Any]:
    guidance: dict[str, dict[str, Any]] = {
        "missing_tool": {
            "action_type": "install_or_configure_kali_tool",
            "title": "Install or configure the missing Web probing tool",
            "operator_action": (
                "Install the missing Kali/Web tool or adjust PATH/container mounts, then rerun Web tool availability."
            ),
            "agent_instruction": (
                "Do not replace the missing tool with an intrusive fallback. Wait for readiness to confirm the binary, "
                "then retry the same approved assets with the same safe profile."
            ),
            "safety_level": "local_environment_change",
            "requires_user_confirmation": True,
            "auto_retry_eligible": False,
            "retry_after_action": True,
            "suggested_profile_updates": {},
            "suggested_readiness_checks": ("web_surface_tool_availability", "kali_tool_path_check"),
        },
        "timeout": {
            "action_type": "narrow_profile_or_increase_timeout",
            "title": "Reduce probe breadth or increase timeout within the approved window",
            "operator_action": (
                "Retry fewer assets/tools first; increase timeout only when it fits the engagement time window and quota."
            ),
            "agent_instruction": (
                "Prefer narrowing the approved asset/tool profile before increasing runtime. Preserve rate limits and "
                "do not infer target vulnerability from timeout alone."
            ),
            "safety_level": "stage1_safe_profile_change",
            "requires_user_confirmation": True,
            "auto_retry_eligible": False,
            "retry_after_action": True,
            "suggested_profile_updates": {
                "profile.max_assets": "lower_batch_size",
                "execution.timeout_seconds": "increase_only_after_user_confirmation",
            },
            "suggested_readiness_checks": ("quota_window_check",),
        },
        "policy_blocked": {
            "action_type": "review_stage1_tool_policy",
            "title": "Review Stage 1 safe-tool policy",
            "operator_action": "Review the Web tool allowlist and Stage 1 policy before enabling any blocked command.",
            "agent_instruction": (
                "Keep Web Asset Agent non-destructive. If the desired action is exploit/RCE/control, create a Host Agent "
                "handoff instead of changing Stage 1 policy."
            ),
            "safety_level": "policy_review_required",
            "requires_user_confirmation": True,
            "auto_retry_eligible": False,
            "retry_after_action": False,
            "suggested_profile_updates": {},
            "suggested_readiness_checks": ("scope_guard_policy_check",),
        },
        "rate_limited": {
            "action_type": "backoff_and_reduce_rate",
            "title": "Back off and reduce Web probing rate",
            "operator_action": "Lower concurrency/batch size or move noisy discovery back to passive mode before retrying.",
            "agent_instruction": (
                "Switch to passive or lower-volume checks. Do not compensate for rate limiting by adding more endpoints "
                "or bypass-style payloads."
            ),
            "safety_level": "stage1_safe_profile_change",
            "requires_user_confirmation": False,
            "auto_retry_eligible": True,
            "retry_after_action": True,
            "suggested_profile_updates": {
                "profile.max_assets": "lower_batch_size",
                "execution.rate": "reduce",
                "profile.include_katana": "disable_for_retry_if_noisy",
            },
            "suggested_readiness_checks": ("quota_window_check",),
        },
        "dns_resolution": {
            "action_type": "refresh_dns_resolution",
            "title": "Refresh DNS resolution before active probing",
            "operator_action": "Verify resolver configuration, split-horizon needs, and asset DNS snapshot before retrying.",
            "agent_instruction": (
                "Return to DNS/Ownership worker or passive discovery evidence; retry active probes only for the same "
                "approved assets after DNS evidence is refreshed."
            ),
            "safety_level": "stage1_safe_asset_context_refresh",
            "requires_user_confirmation": False,
            "auto_retry_eligible": True,
            "retry_after_action": True,
            "suggested_profile_updates": {"worker": "dns_ownership_refresh_before_probe"},
            "suggested_readiness_checks": ("dns_resolver_check",),
        },
        "connection_failure": {
            "action_type": "rerun_http_liveness_probe",
            "title": "Re-check HTTP liveness and avoid deeper validation until reachable",
            "operator_action": "Retry lightweight liveness checks and keep deeper safe validation disabled until reachable.",
            "agent_instruction": (
                "Use httpx/tlsx-style liveness evidence first. Do not run nuclei/katana against services that are not "
                "currently reachable."
            ),
            "safety_level": "stage1_safe_probe_order_change",
            "requires_user_confirmation": False,
            "auto_retry_eligible": True,
            "retry_after_action": True,
            "suggested_profile_updates": {
                "profile.include_nuclei_safe": False,
                "profile.include_katana": False,
            },
            "suggested_readiness_checks": ("http_liveness_check",),
        },
        "tls_handshake": {
            "action_type": "retry_tls_aware_probe",
            "title": "Retry with TLS-aware probing and preserve certificate evidence",
            "operator_action": "Collect TLS/certificate evidence first, then retry HTTP checks with the same approved host.",
            "agent_instruction": (
                "Prefer tlsx and httpx TLS-aware output. Treat certificate/handshake issues as Web surface evidence, "
                "not as proof of exploitability."
            ),
            "safety_level": "stage1_safe_probe_order_change",
            "requires_user_confirmation": False,
            "auto_retry_eligible": True,
            "retry_after_action": True,
            "suggested_profile_updates": {
                "profile.include_tlsx": True,
                "profile.include_nuclei_safe": False,
            },
            "suggested_readiness_checks": ("tls_probe_check",),
        },
        "scanner_template_error": {
            "action_type": "refresh_safe_template_catalog",
            "title": "Refresh or repair the safe-template catalog",
            "operator_action": "Fix Nuclei safe template paths/version and verify excluded intrusive tags remain blocked.",
            "agent_instruction": (
                "Only use approved safe templates. Do not substitute high/critical, exploit, intrusive, fuzz, oast, or "
                "bruteforce templates to make progress."
            ),
            "safety_level": "local_template_catalog_change",
            "requires_user_confirmation": True,
            "auto_retry_eligible": False,
            "retry_after_action": True,
            "suggested_profile_updates": {"profile.include_nuclei_safe": "retry_after_safe_catalog_check"},
            "suggested_readiness_checks": ("nuclei_safe_template_policy_check",),
        },
        "local_permission": {
            "action_type": "fix_local_permissions",
            "title": "Fix local Kali/container permissions",
            "operator_action": "Repair local file, binary, Docker socket, or sandbox permissions before retrying.",
            "agent_instruction": "Classify this as local execution feedback only; do not attach it as target evidence.",
            "safety_level": "local_environment_change",
            "requires_user_confirmation": True,
            "auto_retry_eligible": False,
            "retry_after_action": True,
            "suggested_profile_updates": {},
            "suggested_readiness_checks": ("local_permission_check",),
        },
        "tool_runtime_error": {
            "action_type": "inspect_tool_output",
            "title": "Inspect tool output before retrying",
            "operator_action": "Review stderr/stdout, classify the local failure, and retry only after the cause is clear.",
            "agent_instruction": (
                "Ask for operator review or route to a specialist worker. Do not turn attempted execution into a finding."
            ),
            "safety_level": "operator_review_required",
            "requires_user_confirmation": True,
            "auto_retry_eligible": False,
            "retry_after_action": True,
            "suggested_profile_updates": {},
            "suggested_readiness_checks": ("tool_output_review",),
        },
    }
    return guidance.get(category, guidance["tool_runtime_error"])


def _web_command_failure_category(result: WebSurfaceProbeCommandResult) -> tuple[str, str]:
    stderr = result.stderr.lower()
    stdout = result.stdout.lower()
    combined = f"{stderr}\n{stdout}"
    if result.timed_out or result.exit_code == 124:
        return "timeout", "Increase timeout only if scope/rate limits allow it; otherwise narrow the asset/tool profile."
    if result.exit_code == 126 or "not allowed" in combined:
        return "policy_blocked", "Keep Stage 1 non-destructive; adjust only reviewed allowlist/tool policy."
    if result.exit_code == 127 or "not found" in combined or "no such file" in combined:
        return "missing_tool", "Install or configure the missing Kali Web tool, then rerun readiness/tool availability checks."
    if "rate limit" in combined or "too many requests" in combined or "429" in combined:
        return "rate_limited", "Back off, lower concurrency/rate, or switch to passive/less noisy discovery."
    if "could not resolve" in combined or "no such host" in combined or "name resolution" in combined:
        return "dns_resolution", "Re-check DNS resolution, split-horizon requirements, and approved resolver configuration."
    if "connection refused" in combined or "connection reset" in combined:
        return "connection_failure", "Re-check HTTP liveness and avoid deeper validation until the service is reachable."
    if "tls" in combined or "certificate" in combined or "handshake" in combined:
        return "tls_handshake", "Retry with TLS-aware probing and preserve certificate evidence before drawing conclusions."
    if "template" in combined and ("not found" in combined or "no templates" in combined or "parse" in combined):
        return "scanner_template_error", "Fix safe-template paths or template version; do not replace with intrusive templates."
    if "permission denied" in combined:
        return "local_permission", "Fix local Kali file or binary permissions; this is not target-side evidence."
    return "tool_runtime_error", "Classify the local/tool output before retrying; do not treat attempted execution as a finding."


def _target_asset_ids_from_context(payload: Mapping[str, Any]) -> tuple[str, ...]:
    ids = list(_strings(payload.get("target_asset_ids"), limit=64))
    if ids:
        return tuple(ids)
    for asset in _list(payload.get("target_assets")):
        asset_id = str(_dict(asset).get("asset_id") or "").strip()
        if asset_id:
            ids.append(asset_id)
    return tuple(_dedupe(ids))


def _target_asset_values_from_context(payload: Mapping[str, Any]) -> tuple[str, ...]:
    values: list[str] = []
    for asset in _list(payload.get("target_assets")):
        value = str(_dict(asset).get("value") or "").strip()
        if value:
            values.append(value)
    return tuple(_dedupe(values))


def _skill_names_from_context(payload: Mapping[str, Any]) -> tuple[str, ...]:
    names: list[str] = []
    for item in _list(payload.get("skill_recommendations")):
        rec = _dict(item)
        skill = _dict(rec.get("skill"))
        name = str(skill.get("name") or rec.get("name") or "").strip()
        if name:
            names.append(name)
    for item in _list(payload.get("skills")):
        skill = _dict(item)
        name = str(skill.get("name") or "").strip()
        if name:
            names.append(name)
    return tuple(_dedupe(names))


def _knowledge_source_ids_from_context(payload: Mapping[str, Any]) -> tuple[str, ...]:
    source_ids: list[str] = []
    for item in _list(payload.get("knowledge_hits")):
        hit = _dict(item)
        source = _dict(hit.get("source"))
        source_id = str(source.get("source_id") or hit.get("source_id") or "").strip()
        if source_id:
            source_ids.append(source_id)
    for item in _list(payload.get("knowledge")):
        hit = _dict(item)
        source_id = str(hit.get("source_id") or "").strip()
        if source_id:
            source_ids.append(source_id)
    return tuple(_dedupe(source_ids))


def _tool_catalog_summary_from_context(tool_catalog: Mapping[str, Any]) -> dict[str, tuple[str, ...] | str]:
    callable_tools = [_dict(item) for item in _list(tool_catalog.get("callable_tools"))]
    unavailable_tools = [_dict(item) for item in _list(tool_catalog.get("unavailable_tools"))]
    group_summaries = [_dict(item) for item in _list(tool_catalog.get("group_summaries"))]
    catalog_warnings = _strings(tool_catalog.get("warnings"), limit=6, chars=260)
    role = str(tool_catalog.get("agent_role") or "")
    if role and role != "web_asset_intelligence":
        catalog_warnings = (*catalog_warnings, f"tool catalog role is {role}, expected web_asset_intelligence")
    return {
        "discovery_strategy": _clip(tool_catalog.get("discovery_strategy"), 500),
        "callable_tool_ids": tuple(
            _dedupe(str(tool.get("tool_id") or "").strip() for tool in callable_tools[:16] if tool.get("tool_id"))
        ),
        "missing_tool_ids": tuple(
            _dedupe(str(tool.get("tool_id") or "").strip() for tool in unavailable_tools[:12] if tool.get("tool_id"))
        ),
        "group_summaries": tuple(
            _dedupe(
                _format_tool_group_summary(group)
                for group in group_summaries[:10]
                if str(group.get("tool_group") or "").strip()
            )
        ),
        "prompt_instructions": _strings(tool_catalog.get("prompt_instructions"), limit=6, chars=260),
        "warnings": catalog_warnings,
    }


def _format_tool_group_summary(group: Mapping[str, Any]) -> str:
    name = str(group.get("tool_group") or "").strip()
    callable_count = str(group.get("callable") or 0)
    total_count = str(group.get("total") or 0)
    missing_count = str(group.get("missing") or 0)
    examples = ", ".join(_strings(group.get("examples"), limit=3, chars=80))
    suffix = f" examples={examples}" if examples else ""
    return f"{name}: callable={callable_count}/{total_count}, missing={missing_count}{suffix}"


def _dict(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, Mapping) else {}


def _list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return list(value)
    if isinstance(value, tuple):
        return list(value)
    return []


def _strings(value: Any, *, limit: int, chars: int = 160) -> tuple[str, ...]:
    strings = [_clip(item, chars) for item in _list(value)[:limit] if str(item).strip()]
    return tuple(_dedupe(strings))


def _clip(value: Any, limit: int) -> str:
    text = " ".join(str(value or "").split())
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 15)].rstrip() + " ...[truncated]"


def _safe_path_part(value: str) -> str:
    cleaned = "".join(char if char.isalnum() or char in {"-", "_", "."} else "_" for char in value)
    return cleaned[:160] or "artifact"


def _iter_jsonl(stdout: str, tool_name: str, warnings: list[str]) -> Iterable[tuple[int, Any]]:
    for line_number, raw_line in enumerate(stdout.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            yield line_number, json.loads(line)
        except json.JSONDecodeError as exc:
            warnings.append(f"{tool_name} JSONL line {line_number} could not be parsed: {exc.msg}")


def _first_string(document: object, keys: tuple[str, ...]) -> str | None:
    if not isinstance(document, dict):
        return None
    for key in keys:
        value = document.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _extract_named_value(document: object, keys: tuple[str, ...]) -> str | None:
    if isinstance(document, dict):
        value = _first_string(document, keys)
        if value:
            return value
        for nested in document.values():
            value = _extract_named_value(nested, keys)
            if value:
                return value
    if isinstance(document, list):
        for item in document:
            value = _extract_named_value(item, keys)
            if value:
                return value
    return None


def _best_effort_keyword(value: str, keywords: tuple[str, ...]) -> str | None:
    lowered = value.lower()
    for keyword in keywords:
        if keyword.lower() in lowered:
            return keyword
    return None


def _coerce_str(value: object) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _truncate_text(value: str, max_bytes: int) -> str:
    encoded = value.encode("utf-8")
    if len(encoded) <= max_bytes:
        return value
    truncated = encoded[:max_bytes].decode("utf-8", errors="ignore")
    return f"{truncated}\n[truncated to {max_bytes} bytes]"


def _is_truncated(value: str, max_bytes: int) -> bool:
    return len(value.encode("utf-8")) > max_bytes


def _coerce_output(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def _dedupe(values: Iterable[str]) -> list[str]:
    return sorted({value.strip() for value in values if value and value.strip()})


def _dedupe_evidence_refs(values: Iterable[EvidenceReference]) -> list[EvidenceReference]:
    by_id = {value.evidence_id: value for value in values}
    return [by_id[key] for key in sorted(by_id)]


def _dedupe_relations(values: Iterable[AssetRelation]) -> list[AssetRelation]:
    by_id = {value.relation_id: value for value in values}
    return [by_id[key] for key in sorted(by_id)]


def _dedupe_relation_hints(values: Iterable[WebSurfaceRelationHint]) -> list[WebSurfaceRelationHint]:
    by_key: dict[tuple[str, str], WebSurfaceRelationHint] = {}
    for value in values:
        key = (value.relation_type.value, value.to_asset_id)
        current = by_key.get(key)
        if current is None:
            by_key[key] = value
            continue
        by_key[key] = current.model_copy(
            update={
                "confidence": max(current.confidence, value.confidence),
                "evidence_refs": tuple(_dedupe_evidence_refs((*current.evidence_refs, *value.evidence_refs))),
            }
        )
    return [by_key[key] for key in sorted(by_key)]


def _dedupe_candidate_findings(values: Iterable[CandidateFinding]) -> list[CandidateFinding]:
    by_id: dict[str, CandidateFinding] = {}
    for value in values:
        current = by_id.get(value.finding_id)
        if current is None:
            by_id[value.finding_id] = value
            continue
        by_id[value.finding_id] = current.model_copy(
            update={
                "severity_signal": _max_severity_signal(current.severity_signal, value.severity_signal),
                "evidence_refs": tuple(_dedupe_evidence_refs((*current.evidence_refs, *value.evidence_refs))),
            }
        )
    return [by_id[key] for key in sorted(by_id)]


def _max_severity_signal(left: str, right: str) -> str:
    order = {"unknown": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
    return right if order.get(right.lower(), 0) > order.get(left.lower(), 0) else left


def _dedupe_service_observations(values: Iterable[WebServiceObservation]) -> list[WebServiceObservation]:
    by_id: dict[str, WebServiceObservation] = {}
    for observation in values:
        current = by_id.get(observation.service_id)
        if current is None:
            by_id[observation.service_id] = observation
            continue
        by_id[observation.service_id] = current.model_copy(
            update={
                "url": current.url or observation.url,
                "status_code": current.status_code or observation.status_code,
                "title": current.title or observation.title,
                "technologies": tuple(_dedupe((*current.technologies, *observation.technologies))),
                "source_tool": current.source_tool or observation.source_tool,
                "evidence_refs": tuple(_dedupe_evidence_refs((*current.evidence_refs, *observation.evidence_refs))),
            }
        )
    return [by_id[key] for key in sorted(by_id)]
