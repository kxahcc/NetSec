from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections.abc import Iterable, Sequence
from typing import Any, Literal
from urllib.parse import urlsplit
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from netsec_v2_contracts import AssetType, LayeredQuotas, RiskMode
from netsec_web_intel_agent import DiscoveredAsset, PassiveDiscoveryProfile, WebSurfaceProbeProfile
from netsec_web_intel_agent.domains import is_subdomain, registrable_domain
from netsec_agent_framework import AgentIntakeRoute, AgentIntakeTargetHint, LLMIntakeRouter, route_operator_intake
from netsec_agent_framework.host_domain_contract import CompletionPolicy

from .engagements import EngagementCreateRequest, target_shape_problems, target_shape_warnings
from .localization import ResponseLanguage, response_language_instruction
from .model_config import ModelAgentRole, RoleModelProviderStatus
from .objective_scope import ObjectiveScope


OperatorStartPhase = Literal[
    "asset_discovery",
    "scope_confirmation",
    "web_surface_assessment",
    "host_pentest_direct_review",
]
OperatorSkillMode = Literal["auto", "manual", "disabled"]


class OperatorIntakeRequest(BaseModel):
    """Natural-language operator request used to plan a V2 engagement entry point.

    The planner is intentionally side-effect free. It extracts likely targets,
    start phase, model/knowledge/skill defaults, and confirmation cards. The
    operator must call the commit endpoint before any engagement state is
    created, and active tool execution remains behind the existing stage APIs.
    """

    model_config = ConfigDict(extra="forbid")

    message: str = Field(min_length=1, max_length=8000)
    actor_id: str = Field(default="operator", min_length=1)
    engagement_id: str | None = Field(default=None, min_length=1, max_length=128)
    risk_mode: RiskMode | None = None
    preferred_start_phase: OperatorStartPhase | Literal["auto"] = "auto"
    autonomy_mode: Literal[
        "auto",
        "bounded_exploration",
        "balanced_verification",
        "lab_expansive",
        "operator_gated",
    ] = "auto"
    knowledge_enabled: bool = True
    skill_mode: OperatorSkillMode = "auto"
    use_context_cache: bool = True
    max_knowledge_hits: int = Field(default=6, ge=1, le=12)
    max_context_tokens: int | None = Field(default=None, ge=4096)
    deep_test_target_budget: int | None = Field(default=None, ge=0, le=100)
    #: Recon depth the operator (or the intake model, from the goal) asks for:
    #: ``direct`` | ``standard`` | ``deep``.  The recon plan clamps it to the
    #: observable floor, so this is a request and never the effective value
    #:.  Empty means "nobody said", which is not the same
    #: as asking for the floor.
    requested_intensity: str = Field(default="", max_length=20)
    auto_approve_candidates: bool | None = None
    objectives: str = Field(default="", max_length=4000)
    # Human-readable project name.  The Web composer does not collect one, so
    # an empty value is filled with a derived default at plan time; without it
    # every intake-created engagement shows as its internal ``eng_...`` id in
    # the console and task centre.
    title: str = Field(default="", max_length=200)
    lab_profile_ref: str = Field(default="", max_length=500)
    lab_profile_content: str = Field(default="", max_length=200_000)
    response_language: ResponseLanguage = "en-US"
    explicit_targets: tuple[str, ...] = Field(default_factory=tuple, max_length=100)
    stream_id: str | None = Field(default=None, min_length=1, max_length=160)

    @field_validator("message")
    @classmethod
    def strip_message(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("message must not be empty")
        return stripped

    @field_validator("explicit_targets", mode="before")
    @classmethod
    def normalize_explicit_targets(cls, value: object) -> tuple[str, ...]:
        if value is None:
            return ()
        if isinstance(value, str):
            value = re.split(r"[,\n]", value)
        if not isinstance(value, (list, tuple)):
            raise TypeError("explicit_targets must be a list of target values")
        return tuple(dict.fromkeys(str(item).strip() for item in value if str(item).strip()))


class OperatorIntakeCommitRequest(OperatorIntakeRequest):
    model_config = ConfigDict(extra="forbid")

    seed_candidate_assets: bool = True
    # Despite the name, this is the trigger for the *authoritative Agent graph
    # run* on commit (the Web console always sends true): with it false the
    # engagement is created but nothing executes until the worker pool starts
    # the graph itself.  The commit response reports which of the two happened
    # via ``graph_started`` / ``graph_start_skipped_reason``.
    run_initial_discovery: bool = False
    # Existing API clients may depend on the historical synchronous response.
    # The Web product opts out so task creation returns immediately and the
    # graph lifecycle is visible through the event feed while it runs.
    wait_for_graph: bool = True
    plan_id: str | None = Field(default=None, min_length=1, max_length=160)
    skill_refs: tuple[str, ...] = Field(default_factory=tuple, max_length=32)

    @field_validator("skill_refs", mode="before")
    @classmethod
    def normalize_skill_refs(cls, value: object) -> tuple[str, ...]:
        if value is None:
            return ()
        if isinstance(value, str):
            value = (value,)
        if not isinstance(value, (list, tuple)):
            raise TypeError("skill_refs must be a list of Skill names")
        return tuple(dict.fromkeys(str(item).strip().lower() for item in value if str(item).strip()))


class OperatorIntakeTarget(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    target_type: Literal["root_domain", "cidr", "asn", "ip", "url", "service"]
    value: str
    host: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    scheme: str | None = None
    path: str | None = None
    confidence: float = Field(default=0.75, ge=0.0, le=1.0)
    reason: str = ""


class OperatorRuntimeConfigPlan(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    model_roles: tuple[RoleModelProviderStatus, ...] = Field(default_factory=tuple)
    selected_entry_role: ModelAgentRole
    knowledge_default: Literal["enabled", "disabled"]
    network_context_default: Literal["builtin_direct_http"]
    skill_loading_default: OperatorSkillMode
    use_context_cache: bool
    response_language: ResponseLanguage = "en-US"
    cache_policy: dict[str, Any] = Field(default_factory=dict)
    token_policy: dict[str, Any] = Field(default_factory=dict)


class OperatorInteractionCard(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    card_id: str
    title: str
    summary: str
    action_type: Literal[
        "confirm_scope",
        "configure_model",
        "select_skills",
        "connect_knowledge",
        "run_passive_discovery",
        "approve_assets",
        "run_web_surface_probe",
        "prepare_host_handoff",
    ]
    required: bool = False
    options: tuple[str, ...] = Field(default_factory=tuple)


class OperatorIntakeExecutionStep(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    step_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    phase: str = Field(min_length=1)
    worker_kinds: tuple[str, ...] = Field(default_factory=tuple)
    gate: str = ""
    depends_on: tuple[str, ...] = Field(default_factory=tuple)
    success_criteria: str = ""


class OperatorIntakePlan(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["netsec.operator_intake/1"] = "netsec.operator_intake/1"
    plan_id: str = Field(min_length=1)
    message_hash: str
    normalized_goal: str
    start_phase: OperatorStartPhase
    inferred_intent: Literal[
        "external_asset_discovery",
        "web_surface_assessment",
        "direct_host_pentest_review",
        "mixed_or_unclear",
    ]
    targets: tuple[OperatorIntakeTarget, ...] = Field(default_factory=tuple)
    extracted_ports: tuple[int, ...] = Field(default_factory=tuple)
    engagement_request: EngagementCreateRequest
    initial_discoveries: tuple[DiscoveredAsset, ...] = Field(default_factory=tuple)
    passive_profile: PassiveDiscoveryProfile
    web_probe_profile: WebSurfaceProbeProfile
    agent_context_defaults: dict[str, Any] = Field(default_factory=dict)
    runtime_config: OperatorRuntimeConfigPlan
    intake_route: AgentIntakeRoute
    execution_steps: tuple[OperatorIntakeExecutionStep, ...] = Field(default_factory=tuple)
    confirmation_cards: tuple[OperatorInteractionCard, ...] = Field(default_factory=tuple)
    next_actions: tuple[str, ...] = Field(default_factory=tuple)
    warnings: tuple[str, ...] = Field(default_factory=tuple)
    blockers: tuple[str, ...] = Field(default_factory=tuple)
    #: Depth the operator/model asked for ("direct" | "standard" | "deep"), empty
    #: when nobody said.  The recon plan clamps it to the observable floor, so
    # this is the *request*, never the effective value (design review 03 §4.6:
    #: intake parses it, the plan clamps it, the plan records who decided).
    requested_intensity: str = ""


OperatorIntakeAmendmentKind = Literal[
    "scope_add",
    "phase_advance",
    "focus_shift",
    "parameter_adjust",
    "clarification_only",
    "out_of_scope_proposal",
]


class OperatorIntakeAmendRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str = Field(min_length=1, max_length=128)
    message: str = Field(min_length=1, max_length=8000)
    actor_id: str = Field(default="operator", min_length=1)
    response_language: ResponseLanguage = "en-US"


class OperatorIntakeAmendResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    amendment_id: str
    engagement_id: str
    amendment_kind: OperatorIntakeAmendmentKind
    normalized_message: str
    summary: str
    recommended_actions: tuple[str, ...] = Field(default_factory=tuple)
    requires_confirmation: bool
    detected_targets: tuple[OperatorIntakeTarget, ...] = Field(default_factory=tuple)
    existing_roots: tuple[str, ...] = Field(default_factory=tuple)
    new_roots: tuple[str, ...] = Field(default_factory=tuple)
    confirmation_card: OperatorInteractionCard | None = None
    action_request_id: str = ""
    asset_ids: tuple[str, ...] = Field(default_factory=tuple)


def build_operator_intake_plan(
    request: OperatorIntakeRequest,
    *,
    model_roles: Sequence[RoleModelProviderStatus] = (),
    approved_skill_names: Sequence[str] = (),
    knowledge_source_count: int = 0,
    llm_router: LLMIntakeRouter | None = None,
) -> OperatorIntakePlan:
    intake_route = route_operator_intake(
        request.message,
        preferred_start_phase=request.preferred_start_phase,
        llm_router=llm_router,
        response_language=request.response_language,
    )
    if request.explicit_targets:
        targets = _extract_targets("\n".join(request.explicit_targets))
    else:
        targets = _targets_from_intake_route(intake_route) or _extract_targets(request.message)
    roots = _allowed_roots_from_targets(targets)
    if not roots:
        roots = _fallback_roots_from_message(request.message)
    blockers: list[str] = []
    warnings: list[str] = []
    if not roots:
        blockers.append(_localized_text(request, "未能从请求中识别根域名、CIDR、ASN、URL host 或 IP。", "No root domain, CIDR, ASN, URL host, or IP could be extracted from the request."))
        roots = ("example.invalid",)
    if any(target.target_type == "ip" for target in targets):
        warnings.append(_localized_text(request, "直接 IP 输入会转换为 /32 scope，主动测试前仍需要用户确认。", "Direct IP input is converted to /32 scope and must still pass user confirmation before active testing."))
    if any(target.target_type == "url" and target.path not in (None, "", "/") for target in targets):
        warnings.append(_localized_text(request, "URL path 会作为 Web surface 线索处理，不代表漏洞成立或授权范围扩大。", "URL paths are treated as Web surface hints, not as proof of vulnerability or authorization expansion."))

    risk_mode = _risk_mode_for_request(request, targets)
    quotas = LayeredQuotas()
    if request.deep_test_target_budget is not None:
        quotas = quotas.model_copy(update={"deep_test_targets": request.deep_test_target_budget})
    if request.auto_approve_candidates is not None:
        quotas = quotas.model_copy(update={"auto_approve_candidates": request.auto_approve_candidates})
    root_domains, root_urls, cidrs, asns = _split_allowed_roots(roots)
    # P3: the authorization must name canonical targets.  A host-only root or a
    # truncated IP ("78.1") looks like scope but yields a handful of assets, so
    # the plan carries a readable blocker instead of committing it.
    blockers.extend(
        target_shape_problems(
            root_domains=root_domains,
            root_urls=root_urls,
            cidrs=cidrs,
            asns=asns,
        )
    )
    # A bare-IP-only request is a legitimate direct-host flow, so it is a
    # warning the operator reads before committing, not a blocker.
    warnings.extend(
        target_shape_warnings(
            root_domains=root_domains,
            root_urls=root_urls,
            cidrs=cidrs,
            asns=asns,
        )
    )
    start_phase = intake_route.recommended_start_phase if request.preferred_start_phase == "auto" else request.preferred_start_phase
    inferred_intent = _intent_for_start_phase(start_phase)
    engagement_request = EngagementCreateRequest(
        # Planning a natural-language request creates a fresh user task by
        # default. The Web client passes this planned ID back to commit as an
        # idempotency key; identical prompts must not reopen historical tasks.
        engagement_id=request.engagement_id or _new_engagement_id(),
        title=_engagement_title_for_plan(
            request,
            inferred_intent=inferred_intent,
            targets=targets,
            root_urls=root_urls,
            root_domains=root_domains,
            cidrs=cidrs,
        ),
        root_domains=root_domains,
        root_urls=root_urls,
        cidrs=cidrs,
        asns=asns,
        risk_mode=risk_mode,
        quotas=quotas,
        objectives=_operator_objectives(request, intake_route),
        lab_profile_ref=request.lab_profile_ref,
        lab_profile_content=request.lab_profile_content,
        response_language=request.response_language,
    )
    initial_discoveries = _initial_discoveries(targets)
    extracted_ports = tuple(_dedupe_ints(target.port for target in targets if target.port))
    selected_entry_role = _entry_role_for_start_phase(start_phase)
    runtime_config = _runtime_config_plan(
        request,
        model_roles=model_roles,
        selected_entry_role=selected_entry_role,
        knowledge_source_count=knowledge_source_count,
    )
    passive_profile = _passive_profile_for_plan(start_phase, targets)
    web_probe_profile = _web_probe_profile_for_plan(start_phase, targets)
    agent_context_defaults = _agent_context_defaults(
        request,
        start_phase=start_phase,
        selected_entry_role=selected_entry_role,
        extracted_ports=extracted_ports,
    )
    confirmation_cards = _confirmation_cards(
        request,
        start_phase=start_phase,
        roots=roots,
        targets=targets,
        model_roles=model_roles,
        approved_skill_names=approved_skill_names,
        knowledge_source_count=knowledge_source_count,
    )
    next_actions = _next_actions_for_start_phase(start_phase)
    if request.knowledge_enabled and knowledge_source_count == 0:
        warnings.append(_localized_text(request, "Knowledge 已启用，但控制面当前没有可用的已索引知识源计数。", "Knowledge is enabled, but the runtime catalog currently has no indexed source count from the control plane."))
    if request.skill_mode != "disabled" and not approved_skill_names:
        warnings.append(_localized_text(request, "Skill 加载已启用，但 registry 快照中还没有 approved Skill。", "Skill loading is enabled, but no approved Skill was reported by the registry snapshot."))
    warnings.extend(intake_route.warnings)
    effective_intake_route = intake_route
    route_blockers = tuple(intake_route.blockers)
    if roots and targets:
        route_blockers = tuple(
            blocker for blocker in route_blockers if not _is_target_extraction_blocker(blocker)
        )
        effective_intake_route = intake_route.model_copy(
            update={"blockers": route_blockers}
        )
    blockers.extend(route_blockers)
    return OperatorIntakePlan(
        plan_id=f"intake_plan_{uuid4().hex}",
        message_hash=_sha256(
            request.message
            if not request.explicit_targets
            else f"{request.message}\nexplicit_targets={json.dumps(request.explicit_targets, ensure_ascii=False)}"
        ),
        normalized_goal=_normalized_goal(request.message),
        start_phase=start_phase,
        inferred_intent=inferred_intent,
        targets=targets,
        extracted_ports=extracted_ports,
        engagement_request=engagement_request,
        initial_discoveries=initial_discoveries,
        passive_profile=passive_profile,
        web_probe_profile=web_probe_profile,
        agent_context_defaults=agent_context_defaults,
        runtime_config=runtime_config,
        intake_route=effective_intake_route,
        execution_steps=_execution_steps_for_start_phase(start_phase),
        confirmation_cards=confirmation_cards,
        next_actions=next_actions,
        warnings=tuple(_dedupe(warnings)),
        blockers=tuple(blockers),
        requested_intensity=_normalized_requested_intensity(request.requested_intensity),
    )


def _normalized_requested_intensity(value: str) -> str:
    """The one vocabulary the recon plan understands; anything else is "unset"."""

    normalized = str(value or "").strip().lower()
    return normalized if normalized in {"direct", "standard", "deep"} else ""


def _execution_steps_for_start_phase(
    start_phase: OperatorStartPhase,
) -> tuple[OperatorIntakeExecutionStep, ...]:
    """Build the canonical plan-then-execute step chain for an entry phase."""

    full_chain: tuple[OperatorIntakeExecutionStep, ...] = (
        OperatorIntakeExecutionStep(
            step_id="scope_confirmation",
            title="Confirm scope, risk mode and quotas",
            phase="scope_confirmation",
            worker_kinds=("supervisor",),
            gate="operator_scope_confirmation",
            success_criteria="ScopePolicySnapshot confirmed and candidate assets seeded.",
        ),
        OperatorIntakeExecutionStep(
            step_id="passive_discovery",
            title="Passive subdomain/asset discovery",
            phase="asset_discovery",
            worker_kinds=("passive_recon",),
            depends_on=("scope_confirmation",),
            success_criteria="Candidate assets discovered with source citations.",
        ),
        OperatorIntakeExecutionStep(
            step_id="dns_ownership",
            title="DNS resolution and ownership boundary analysis",
            phase="asset_discovery",
            worker_kinds=("dns_ownership",),
            depends_on=("passive_discovery",),
            success_criteria="Assets resolved and boundary/ownership evidence recorded.",
        ),
        OperatorIntakeExecutionStep(
            step_id="web_surface",
            title="Web/API attack-surface assessment",
            phase="web_surface_assessment",
            worker_kinds=("web_surface", "technology_waf", "knowledge_retriever", "skill_loader"),
            gate="operator_asset_review",
            depends_on=("dns_ownership",),
            success_criteria="web_assessment recorded with coverage, channels and evidence refs.",
        ),
        OperatorIntakeExecutionStep(
            step_id="safe_validation",
            title="Safe validation of candidate findings",
            phase="web_surface_assessment",
            worker_kinds=("safe_validation",),
            depends_on=("web_surface",),
            success_criteria="Candidates promoted or refuted with target-bound evidence.",
        ),
        OperatorIntakeExecutionStep(
            step_id="stage1_summary",
            title="Stage 1 coverage summary and attack paths",
            phase="stage1_summary",
            worker_kinds=("attack_correlator", "supervisor"),
            depends_on=("safe_validation",),
            success_criteria="stage1.summary event emitted with coverage and handoff input.",
        ),
        OperatorIntakeExecutionStep(
            step_id="target_selection",
            title="Select Stage 2 targets and prepare handoff",
            phase="target_selection",
            worker_kinds=("host_handoff",),
            gate="stage2_target_selection",
            depends_on=("stage1_summary",),
            success_criteria="Handoff prepared for each selected approved target.",
        ),
        OperatorIntakeExecutionStep(
            step_id="host_pentest",
            title="Host proof-loop deep testing",
            phase="host_pentest",
            worker_kinds=("host_pentest", "evidence_judge"),
            depends_on=("target_selection",),
            success_criteria="Host findings validated with L1-L5 evidence.",
        ),
        OperatorIntakeExecutionStep(
            step_id="report_recovery",
            title="Report, recovery and experience distillation",
            phase="report",
            worker_kinds=("supervisor", "skill_distiller"),
            depends_on=("host_pentest",),
            success_criteria="Report revision exists; successful methods distilled.",
        ),
    )
    if start_phase == "host_pentest_direct_review":
        return tuple(step for step in full_chain if step.step_id in {"target_selection", "host_pentest", "report_recovery"})
    if start_phase == "web_surface_assessment":
        return tuple(
            step
            for step in full_chain
            if step.step_id in {"web_surface", "safe_validation", "stage1_summary", "target_selection", "host_pentest", "report_recovery"}
        )
    if start_phase == "scope_confirmation":
        return full_chain
    return full_chain


def plan_operator_intake_amendment(
    request: OperatorIntakeAmendRequest,
    *,
    existing_roots: Sequence[str] = (),
    existing_goal: str = "",
    llm_router: LLMIntakeRouter | None = None,
) -> OperatorIntakeAmendResponse:
    """Re-route an incremental operator message against the running mission.

    The amendment is a planning-layer decision, not an execution mutation:
    scope additions produce a confirmation card, phase jumps are recommended
    as actions, and pure clarifications are recorded for the next planner turn.
    """

    route = route_operator_intake(
        request.message,
        llm_router=llm_router,
        response_language=request.response_language,
    )
    targets = _targets_from_intake_route(route) or _extract_targets(request.message)
    roots = _allowed_roots_from_targets(targets)
    existing = tuple(existing_roots)
    new_roots = tuple(root for root in roots if root not in existing)
    normalized = _normalized_goal(request.message)
    summary = normalized
    recommended: list[str] = []
    requires_confirmation = False
    card: OperatorInteractionCard | None = None

    if new_roots:
        kind: OperatorIntakeAmendmentKind = "scope_add"
        requires_confirmation = True
        summary = (
            f"检测到未在现有授权范围中的新目标: {', '.join(new_roots[:5])}。"
            f"（现有范围: {', '.join(existing[:5]) or '空'}）"
        )
        recommended = [
            "确认后将新目标加入 ScopePolicySnapshot 并重新规划。",
            "拒绝则保持当前范围不变。",
        ]
        card = OperatorInteractionCard(
            card_id=f"amend_scope_{uuid4().hex[:12]}",
            title="追加授权范围确认",
            summary=summary,
            action_type="confirm_scope",
            required=True,
            options=tuple(new_roots[:8]),
        )
    elif _message_indicates_phase_intent(request.message) and existing_goal:
        host_intent = _message_indicates_host_intent(request.message)
        kind = "phase_advance"
        requires_confirmation = host_intent
        summary = (
            "指令建议进入 Host 深测阶段；需先完成/确认现有资产与 Web 评估结论。"
            if host_intent
            else "指令把关注点切换到 Web 评估阶段。"
        )
        recommended = (
            ["准备 Host Handoff 并选择目标。", "若资产/评估未完成，先完成 Stage 1 再交接。"]
            if host_intent
            else ["按 Web 评估继续当前任务。"]
        )
    elif route.inferred_intent == "mixed_or_unclear" or not targets:
        kind = "clarification_only"
        summary = "追加指令没有明确目标或阶段变化，已记录为澄清信息；请补充目标、范围或期望阶段。"
        recommended = ["补充目标域名/IP/URL。", "说明希望推进到哪个阶段（资产发现/Web 评估/Host 深测）。"]
    else:
        kind = "focus_shift"
        summary = "追加指令已记录，用于调整当前任务的关注重点。"
        recommended = ["继续当前任务并参考本次补充。"]

    return OperatorIntakeAmendResponse(
        amendment_id=f"intake_amend_{uuid4().hex}",
        engagement_id=request.engagement_id,
        amendment_kind=kind,
        normalized_message=normalized,
        summary=summary,
        recommended_actions=tuple(recommended),
        requires_confirmation=requires_confirmation,
        detected_targets=targets,
        existing_roots=existing,
        new_roots=new_roots,
        confirmation_card=card,
    )


def _message_indicates_phase_intent(message: str) -> bool:
    """Detect explicit stage-intent phrasing in an incremental message."""

    normalized = message.strip().lower()
    markers = (
        "host",
        "深测",
        "第二阶段",
        "第二阶",
        "stage 2",
        "web 评估",
        "web评估",
        "攻击面",
        "开始评估",
        "进入",
        "推进到",
        "下一步",
    )
    return any(marker in normalized for marker in markers)


def _message_indicates_host_intent(message: str) -> bool:
    normalized = message.strip().lower()
    return any(
        marker in normalized
        for marker in ("host", "深测", "第二阶段", "第二阶", "stage 2", "主機", "主机")
    )


def _is_target_extraction_blocker(value: str) -> bool:
    normalized = value.strip().lower()
    if not normalized:
        return False
    return any(
        marker in normalized
        for marker in (
            "no root domain",
            "could be extracted",
            "未能从请求中识别",
            "未识别到域名",
            "未识别到",
            "没有可用的已验证目标线索",
            "no validated target hints",
        )
    )


def _extract_targets(message: str) -> tuple[OperatorIntakeTarget, ...]:
    targets: list[OperatorIntakeTarget] = []
    consumed_hosts: set[str] = set()
    for raw_url in _extract_urls(message):
        parsed = urlsplit(raw_url)
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        if not host:
            continue
        port = _safe_port(parsed.port)
        consumed_hosts.add(host)
        targets.append(
            OperatorIntakeTarget(
                target_type="url",
                value=_normalize_url_for_intake(raw_url),
                host=host,
                port=port,
                scheme=(parsed.scheme or "https").lower(),
                path=parsed.path or "/",
                confidence=0.95,
                reason="URL was explicitly supplied by the operator.",
            )
        )
        if port:
            targets.append(
                OperatorIntakeTarget(
                    target_type="service",
                    value=f"{host}:{port}",
                    host=host,
                    port=port,
                    scheme=(parsed.scheme or "").lower() or None,
                    confidence=0.85,
                    reason="Port was supplied as part of a URL.",
                )
            )
    for cidr in _extract_cidrs(message):
        targets.append(
            OperatorIntakeTarget(
                target_type="cidr",
                value=cidr,
                confidence=0.95,
                reason="CIDR notation was explicitly supplied.",
            )
        )
    for asn in _extract_asns(message):
        targets.append(
            OperatorIntakeTarget(
                target_type="asn",
                value=asn,
                confidence=0.95,
                reason="ASN notation was explicitly supplied.",
            )
        )
    ports = _extract_ports(message)
    for ip in _extract_ips(message):
        if any(ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False) for cidr in _extract_cidrs(message)):
            continue
        targets.append(
            OperatorIntakeTarget(
                target_type="ip",
                value=ip,
                host=ip,
                port=ports[0] if len(ports) == 1 else None,
                confidence=0.9,
                reason="IP address was explicitly supplied.",
            )
        )
    for domain in _extract_domains(message):
        if domain in consumed_hosts or _is_ipv4(domain):
            continue
        targets.append(
            OperatorIntakeTarget(
                target_type="root_domain",
                value=domain,
                host=domain,
                port=ports[0] if len(ports) == 1 and ":" in message and domain in message else None,
                confidence=0.82,
                reason="Domain-like token was extracted from the request.",
            )
        )
    for port in ports:
        for target in tuple(targets):
            if (
                target.target_type in {"ip", "root_domain"}
                and target.port in {None, port}
                and _target_port_adjacent(message, target.value, port)
            ):
                targets.append(
                    OperatorIntakeTarget(
                        target_type="service",
                        value=f"{target.value}:{port}",
                        host=target.value,
                        port=port,
                        confidence=0.8,
                        reason="Port was supplied near a host/IP target.",
                    )
                )
    return tuple(_dedupe_targets(targets))


def _targets_from_intake_route(route: AgentIntakeRoute) -> tuple[OperatorIntakeTarget, ...]:
    targets = [
        _target_from_intake_hint(hint)
        for hint in route.target_hints
    ]
    return tuple(_dedupe_targets(target for target in targets if target is not None))


def _target_from_intake_hint(hint: AgentIntakeTargetHint) -> OperatorIntakeTarget | None:
    if not hint.value.strip():
        return None
    return OperatorIntakeTarget(
        target_type=hint.target_type,
        value=hint.value,
        host=hint.host or None,
        port=hint.port,
        scheme=hint.scheme or None,
        path=hint.path or None,
        confidence=hint.confidence,
        reason=hint.evidence or "Target hint returned by LLM-first intake router.",
    )


def _engagement_title_for_plan(
    request: OperatorIntakeRequest,
    *,
    inferred_intent: str,
    targets: Sequence[OperatorIntakeTarget],
    root_urls: Sequence[str],
    root_domains: Sequence[str],
    cidrs: Sequence[str],
) -> str:
    """A non-empty, human-readable project name for an intake-created task.

    The Web composer does not ask for a name and the console falls back to the
    internal ``eng_...`` id when the title is blank, so the operator could not
    tell two runs apart.  Prefer an explicit title, then derive one from the
    entry point plus the interpreted intent (never from lab-specific words).
    """

    explicit = request.title.strip()
    if explicit:
        return explicit[:200]
    intent_label = _localized_text(
        request,
        {
            "external_asset_discovery": "资产发现",
            "web_surface_assessment": "Web 攻击面评估",
            "direct_host_pentest_review": "主机验证",
            "mixed_or_unclear": "综合评估",
        }.get(inferred_intent, "安全评估"),
        {
            "external_asset_discovery": "Asset discovery",
            "web_surface_assessment": "Web surface assessment",
            "direct_host_pentest_review": "Host validation",
            "mixed_or_unclear": "Assessment",
        }.get(inferred_intent, "Security assessment"),
    )
    primary = next(
        (
            str(value)
            for value in (*root_urls, *root_domains, *cidrs, *(target.value for target in targets))
            if value
        ),
        "",
    )
    if primary:
        return f"{intent_label} · {primary}"[:200]
    first_line = next((line.strip() for line in request.message.splitlines() if line.strip()), "")
    return (first_line or intent_label)[:200]


def _allowed_roots_from_targets(targets: Sequence[OperatorIntakeTarget]) -> tuple[str, ...]:
    roots: list[str] = []
    for target in targets:
        if target.target_type == "cidr":
            roots.append(target.value)
        elif target.target_type == "asn":
            roots.append(target.value)
        elif target.target_type == "ip":
            roots.append(f"{target.value}/32")
        elif target.target_type == "url" and target.host:
            origin = _url_origin(target)
            if origin:
                # Keep the operator's actual entry point (scheme + host + port)
                # as the scope root; a host that is a bare IP would otherwise
                # become an authorization that names no reachable service.
                roots.append(origin)
            if not _looks_like_bare_ip(target.host):
                _append_domain_root(roots, target.host)
        elif target.target_type == "root_domain":
            _append_domain_root(roots, target.value)
    return tuple(_dedupe(roots))


def _looks_like_bare_ip(value: str) -> bool:
    import ipaddress  # noqa: PLC0415 - keep module import light

    try:
        ipaddress.ip_address(str(value).strip())
    except ValueError:
        return False
    return True


def _url_origin(target: OperatorIntakeTarget) -> str:
    """``http://host:port`` for a URL target, or "" when it cannot be built."""

    scheme = str(target.scheme or "").strip().lower() or "http"
    if scheme not in {"http", "https"}:
        return ""
    host = str(target.host or "").strip()
    if not host:
        return ""
    port = target.port
    default_port = 443 if scheme == "https" else 80
    if port and int(port) != default_port:
        return f"{scheme}://{host}:{int(port)}/"
    return f"{scheme}://{host}/"


def _append_domain_root(roots: list[str], domain: str) -> None:
    """Append a domain scope root, expanding a subdomain to its parent.

    The explicit host stays in scope and the registrable parent is added so
    passive discovery (subfinder/amass) and boundary checks cover the actual
    root domain instead of silently probing only ``www.<domain>``.
    """

    roots.append(domain)
    if is_subdomain(domain):
        parent = registrable_domain(domain)
        if parent != domain:
            roots.append(parent)


def _fallback_roots_from_message(message: str) -> tuple[str, ...]:
    domains = _extract_domains(message)
    roots: list[str] = []
    for domain in domains[:1]:
        _append_domain_root(roots, domain)
    return tuple(_dedupe(roots))


def _split_allowed_roots(
    roots: Sequence[str],
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    """Split intake roots into canonical domain / URL / CIDR / ASN buckets.

    A URL root keeps its scheme and port.  A URL target used to contribute only
    ``target.host``, so the authorization ended up as a *host-only* root with no
    scheme or port even though the operator's entry point was a URL.  Keeping
    the origin makes the authorization say what the operator meant.
    """

    root_domains: list[str] = []
    root_urls: list[str] = []
    cidrs: list[str] = []
    asns: list[str] = []
    for root in roots:
        normalized = root.strip()
        if _looks_like_asn(normalized):
            asns.append(_normalize_asn(normalized))
            continue
        if _looks_like_cidr(normalized):
            cidrs.append(str(ipaddress.ip_network(normalized, strict=False)))
            continue
        if normalized.lower().startswith(("http://", "https://")):
            root_urls.append(normalized)
            continue
        root_domains.append(normalized.rstrip(".").lower())
    return (
        tuple(_dedupe(root_domains)),
        tuple(_dedupe(root_urls)),
        tuple(_dedupe(cidrs)),
        tuple(_dedupe(asns)),
    )


def _coverage_host_key(value: str | None) -> str:
    """Host part of a target value, normalised for endpoint comparison."""

    text = str(value or "").strip().lower().rstrip(".")
    if "://" in text:
        text = urlsplit(text).hostname or ""
    return text.split("/", 1)[0]


def _initial_discoveries(targets: Sequence[OperatorIntakeTarget]) -> tuple[DiscoveredAsset, ...]:
    discoveries: list[DiscoveredAsset] = []
    source_id = "operator_intake"
    # An explicit URL already names its endpoint (scheme/host/port/path), so the
    # IP and SERVICE views of that same endpoint are *aspects* of it, not
    # separate assets.  Emitting them as peers cluttered the asset graph with
    # near-duplicate nodes (recorded: one URL scope produced url + service + ip
    # for a single endpoint) and every consumer collapses them again anyway
    # (stage2_readiness._canonical_host_execution_assets prefers URL > SERVICE >
    # IP).  An IP/service target that no URL covers is untouched, so direct-host
    # scopes behave exactly as before.
    covered_hosts = {
        _coverage_host_key(target.host)
        for target in targets
        if target.target_type == "url" and target.host
    }
    covered_endpoints = {
        (_coverage_host_key(target.host), target.port)
        for target in targets
        if target.target_type == "url" and target.host
    }
    for target in targets:
        if target.target_type == "url":
            discoveries.append(
                DiscoveredAsset(
                    asset_type=AssetType.URL,
                    value=target.value,
                    source_id=source_id,
                    source_note=target.reason,
                    source_type="operator_natural_language",
                    risk_flags=("url_path_hint",) if target.path not in {None, "", "/"} else (),
                )
            )
            if target.host and is_subdomain(target.host):
                discoveries.append(
                    DiscoveredAsset(
                        asset_type=AssetType.SUBDOMAIN,
                        value=target.host,
                        source_id=source_id,
                        source_note=target.reason,
                        source_type="operator_natural_language",
                    )
                )
        elif target.target_type == "ip":
            if _coverage_host_key(target.value) in covered_hosts:
                continue
            discoveries.append(
                DiscoveredAsset(
                    asset_type=AssetType.IP,
                    value=target.value,
                    source_id=source_id,
                    source_note=target.reason,
                    source_type="operator_natural_language",
                    risk_flags=("direct_ip_scope",),
                )
            )
        elif target.target_type == "service":
            if (_coverage_host_key(target.host or target.value), target.port) in covered_endpoints:
                continue
            discoveries.append(
                DiscoveredAsset(
                    asset_type=AssetType.SERVICE,
                    value=target.value,
                    source_id=source_id,
                    source_note=target.reason,
                    source_type="operator_natural_language",
                    risk_flags=("port_hint",),
                )
            )
        elif target.target_type == "root_domain":
            if is_subdomain(target.value):
                discoveries.append(
                    DiscoveredAsset(
                        asset_type=AssetType.SUBDOMAIN,
                        value=target.value,
                        source_id=source_id,
                        source_note=target.reason,
                        source_type="operator_natural_language",
                    )
                )
                parent = registrable_domain(target.value)
                if parent != target.value:
                    discoveries.append(
                        DiscoveredAsset(
                            asset_type=AssetType.ROOT_DOMAIN,
                            value=parent,
                            source_id=source_id,
                            source_note=target.reason,
                            source_type="operator_scope_expansion",
                        )
                    )
            else:
                discoveries.append(
                    DiscoveredAsset(
                        asset_type=AssetType.ROOT_DOMAIN,
                        value=target.value,
                        source_id=source_id,
                        source_note=target.reason,
                        source_type="operator_natural_language",
                    )
                )
    return tuple(_dedupe_discoveries(discoveries))


def _risk_mode_for_request(request: OperatorIntakeRequest, targets: Sequence[OperatorIntakeTarget]) -> RiskMode:
    if request.risk_mode is not None:
        return request.risk_mode
    # An intake request without an explicit mode defaults to full autonomy
    # inside the authorized scope. The Web composer always sends its selected
    # risk mode, so this branch is only an API/no-input fallback; it must not
    # infer authorization from wording in the message.
    return RiskMode.OPEN_MODE




def _intent_for_start_phase(start_phase: OperatorStartPhase) -> Literal[
    "external_asset_discovery",
    "web_surface_assessment",
    "direct_host_pentest_review",
    "mixed_or_unclear",
]:
    if start_phase == "asset_discovery":
        return "external_asset_discovery"
    if start_phase == "web_surface_assessment":
        return "web_surface_assessment"
    if start_phase == "host_pentest_direct_review":
        return "direct_host_pentest_review"
    return "mixed_or_unclear"


def _entry_role_for_start_phase(start_phase: OperatorStartPhase) -> ModelAgentRole:
    if start_phase == "host_pentest_direct_review":
        return "host_pentest"
    if start_phase in {"asset_discovery", "scope_confirmation", "web_surface_assessment"}:
        return "web_asset_intelligence"
    return "supervisor"


def _runtime_config_plan(
    request: OperatorIntakeRequest,
    *,
    model_roles: Sequence[RoleModelProviderStatus],
    selected_entry_role: ModelAgentRole,
    knowledge_source_count: int,
) -> OperatorRuntimeConfigPlan:
    return OperatorRuntimeConfigPlan(
        model_roles=tuple(model_roles),
        selected_entry_role=selected_entry_role,
        knowledge_default="enabled" if request.knowledge_enabled else "disabled",
        network_context_default="builtin_direct_http",
        skill_loading_default=request.skill_mode,
        use_context_cache=request.use_context_cache,
        response_language=request.response_language,
        cache_policy={
            "context_cache_key": _cache_key(request.message, selected_entry_role),
            "cache_reads_enabled": request.use_context_cache,
            "cache_writes_enabled": request.use_context_cache,
            "cache_scope": "engagement_intake_and_agent_context",
            "knowledge_source_count_at_plan": knowledge_source_count,
            "response_language": request.response_language,
        },
        token_policy={
            "max_knowledge_hits": request.max_knowledge_hits,
            "max_context_tokens": request.max_context_tokens,
            "prompt_slimming": "phase_scoped_context_pack",
            "raw_tool_output_policy": "artifact_reference_only",
            "response_language_instruction": response_language_instruction(request.response_language),
        },
    )


def _passive_profile_for_plan(
    start_phase: OperatorStartPhase,
    targets: Sequence[OperatorIntakeTarget],
) -> PassiveDiscoveryProfile:
    connector_names = ("scope_seed", "subfinder", "amass_passive") if _has_domain_scope(targets) else ("scope_seed",)
    return PassiveDiscoveryProfile(
        connector_names=connector_names,
        dry_run=True,
        include_scope_seeds=True,
    )


def _web_probe_profile_for_plan(
    start_phase: OperatorStartPhase,
    targets: Sequence[OperatorIntakeTarget],
) -> WebSurfaceProbeProfile:
    include_katana = start_phase == "web_surface_assessment" and any(target.target_type == "url" for target in targets)
    include_nuclei_safe = start_phase == "web_surface_assessment"
    # Stage 1 service/port lane: an IP/CIDR scope produced almost no assets
    # while these were only enabled on the Host review path, because httpx/tlsx
    # describe the Web surface only and `dig` covers domains only.  Stage 1
    # still cannot run a full sweep -- the deterministic naabu/nmap commands are
    # top-ports/`-sV --version-light` and execution is metered by the
    # `port_scan` quota (see the web-surface bootstrap in app.py).
    include_port_lane = start_phase in {"web_surface_assessment", "host_pentest_direct_review"}
    include_naabu = include_port_lane
    include_nmap = include_port_lane
    return WebSurfaceProbeProfile(
        dry_run=True,
        include_httpx=True,
        include_tlsx=True,
        include_wafw00f=True,
        include_cdncheck=True,
        include_katana=include_katana,
        include_nuclei_safe=include_nuclei_safe,
        include_naabu=include_naabu,
        include_nmap=include_nmap,
    )


def _agent_context_defaults(
    request: OperatorIntakeRequest,
    *,
    start_phase: OperatorStartPhase,
    selected_entry_role: ModelAgentRole,
    extracted_ports: Sequence[int],
) -> dict[str, Any]:
    autonomy_mode = request.autonomy_mode
    if autonomy_mode == "auto":
        autonomy_mode = "lab_expansive" if _looks_like_lab_request(request.message) else "bounded_exploration"
    requested_depth = _normalized_requested_intensity(request.requested_intensity)
    if requested_depth not in {"direct", "standard", "deep"}:
        requested_depth = "standard"
    completion_depth = {
        "direct": "discovery",
        "standard": "validation",
        "deep": "impact",
    }[requested_depth]
    return {
        "agent_role": selected_entry_role,
        "explicit_goal": _normalized_goal(request.message),
        "autonomy_mode_override": autonomy_mode,
        "requested_depth": completion_depth,
        "completion_policy": CompletionPolicy.default_for(
            risk_mode=str(request.risk_mode or ""),
            requested_depth=completion_depth,
        ).model_dump(mode="json"),
        "max_knowledge_hits": request.max_knowledge_hits,
        "include_untrusted_knowledge": True,
        "include_expired_knowledge": False,
        "start_phase_hint": start_phase,
        "port_hints": list(extracted_ports),
        "response_language": request.response_language,
        "response_language_instruction": response_language_instruction(request.response_language),
    }


def _localized_text(request: OperatorIntakeRequest, zh_cn: str, en_us: str) -> str:
    return zh_cn if request.response_language == "zh-CN" else en_us


def _confirmation_cards(
    request: OperatorIntakeRequest,
    *,
    start_phase: OperatorStartPhase,
    roots: Sequence[str],
    targets: Sequence[OperatorIntakeTarget],
    model_roles: Sequence[RoleModelProviderStatus],
    approved_skill_names: Sequence[str],
    knowledge_source_count: int,
) -> tuple[OperatorInteractionCard, ...]:
    cards: list[OperatorInteractionCard] = [
        OperatorInteractionCard(
            card_id="confirm_scope",
            title=_localized_text(request, "确认授权范围", "Confirm authorized scope"),
            summary=_localized_text(
                request,
                f"识别到授权根范围：{', '.join(roots[:8])}。候选资产在复核前不会自动批准。",
                f"Authorized roots inferred: {', '.join(roots[:8])}. Candidate assets remain unapproved until reviewed.",
            ),
            action_type="confirm_scope",
            required=True,
            options=("create_engagement", "edit_scope", "cancel"),
        )
    ]
    if not any(role.configured for role in model_roles if role.role in {"supervisor", "web_asset_intelligence", "host_pentest"}):
        cards.append(
            OperatorInteractionCard(
                card_id="configure_model",
                title=_localized_text(request, "配置模型路由", "Configure model route"),
                summary=_localized_text(
                    request,
                    "未检测到已配置的 Supervisor/Web/Host 模型路由；真实 LLM 执行前需要配置 provider/key。",
                    "No configured Supervisor/Web/Host model route was detected. Configure provider/key before real LLM execution.",
                ),
                action_type="configure_model",
                required=True,
                options=("open_model_config", "continue_dry_run_only"),
            )
        )
    if request.skill_mode != "disabled":
        cards.append(
            OperatorInteractionCard(
                card_id="select_skills",
                title=_localized_text(request, "选择或暂缓 Skills", "Select or defer Skills"),
                summary=_localized_text(
                    request,
                    f"当前有 {len(tuple(approved_skill_names))} 个 approved Skill。首次运行可使用推荐，成功路径后续可沉淀为草稿。",
                    (
                        f"{len(tuple(approved_skill_names))} approved Skill(s) are available. "
                        "The first run can use recommendations, then later successful paths can become drafts."
                    ),
                ),
                action_type="select_skills",
                required=False,
                options=("auto_recommend", "manual_select", "skip"),
            )
        )
    if request.knowledge_enabled:
        cards.append(
            OperatorInteractionCard(
                card_id="knowledge_gateway",
                title=_localized_text(request, "连接 Knowledge Gateway", "Connect Knowledge Gateway"),
                summary=_localized_text(
                    request,
                    f"Knowledge 默认启用；当前 catalog 快照包含 {knowledge_source_count} 个 source。",
                    f"Knowledge is enabled by default; current catalog snapshot reports {knowledge_source_count} source(s).",
                ),
                action_type="connect_knowledge",
                required=False,
                options=("use_current_catalog", "import_more_knowledge", "reindex", "direct_http_ready"),
            )
        )
    if start_phase == "asset_discovery":
        cards.append(
            OperatorInteractionCard(
                card_id="run_passive_discovery",
                title=_localized_text(request, "先执行被动发现", "Run passive discovery first"),
                summary=_localized_text(
                    request,
                    "推荐第一步执行被动资产发现；发现资产在用户批准前保持 candidate。",
                    "Recommended first execution step is passive asset discovery; discovered assets stay candidate until approved.",
                ),
                action_type="run_passive_discovery",
                required=False,
                options=("dry_run_plan", "run_passive_connectors", "skip_to_manual_assets"),
            )
        )
    elif start_phase == "web_surface_assessment":
        cards.append(
            OperatorInteractionCard(
                card_id="run_web_surface_probe",
                title=_localized_text(request, "探测已批准 Web 攻击面", "Probe approved Web surface"),
                summary=_localized_text(
                    request,
                    "推荐在批准 URL/host 候选后执行安全 Web 探测。",
                    "Recommended active step is safe Web probing after approving the URL/host candidate.",
                ),
                action_type="run_web_surface_probe",
                required=False,
                options=("approve_then_dry_run_probe", "approve_then_run_safe_probe", "edit_assets"),
            )
        )
    else:
        cards.append(
            OperatorInteractionCard(
                card_id="prepare_host_handoff",
                title=_localized_text(request, "复核直接 Host handoff", "Review direct Host handoff"),
                summary=_localized_text(
                    request,
                    "直接 IP/service 输入需要先确认并归一化，然后再准备 Host Pentest run。",
                    "Direct IP/service input must be confirmed and normalized before Host Pentest run preparation.",
                ),
                action_type="prepare_host_handoff",
                required=True,
                options=("create_candidate_and_review", "optional_web_probe_first", "cancel"),
            )
        )
    if any(target.target_type == "service" for target in targets):
        cards.append(
            OperatorInteractionCard(
                card_id="port_hint",
                title=_localized_text(request, "已捕获端口线索", "Port hints captured"),
                summary=_localized_text(
                    request,
                    "端口线索会作为 service candidate 和 Agent context hint 传递，不会绕过 scope approval。",
                    "Port hints will be carried as service candidates and Agent context hints; they do not bypass scope approval.",
                ),
                action_type="approve_assets",
                required=False,
                options=("keep_port_hints", "remove_port_hints"),
            )
        )
    return tuple(cards)


def _next_actions_for_start_phase(start_phase: OperatorStartPhase) -> tuple[str, ...]:
    if start_phase == "asset_discovery":
        return (
            "operator_intake:commit",
            "passive-discovery:run",
            "assets:approve_or_reject",
            "web-surface:probe",
            "handoffs:preview",
        )
    if start_phase == "web_surface_assessment":
        return (
            "operator_intake:commit",
            "assets:approve_or_reject",
            "web-surface:probe",
            "skills:selection",
            "handoffs:preview",
        )
    if start_phase == "host_pentest_direct_review":
        return (
            "operator_intake:commit",
            "assets:approve_or_reject",
            "host-runs:prepare",
        )
    return ("operator_intake:commit", "assets:approve_or_reject")


def _extract_urls(message: str) -> tuple[str, ...]:
    urls = []
    for match in re.finditer(r"https?://[^\s,，;；)）<>\"]+", message, flags=re.IGNORECASE):
        urls.append(match.group(0).rstrip("。.,，;；)）]】>"))
    return tuple(_dedupe(urls))


def _extract_cidrs(message: str) -> tuple[str, ...]:
    cidrs: list[str] = []
    for token in _candidate_tokens(message):
        if "/" not in token:
            continue
        try:
            network = ipaddress.ip_network(token, strict=False)
        except ValueError:
            continue
        cidrs.append(str(network))
    return tuple(_dedupe(cidrs))


def _extract_asns(message: str) -> tuple[str, ...]:
    values = []
    for match in re.finditer(r"\bAS\s*\d+\b", message, flags=re.IGNORECASE):
        values.append(_normalize_asn(match.group(0)))
    return tuple(_dedupe(values))


def _extract_ips(message: str) -> tuple[str, ...]:
    values: list[str] = []
    for match in re.finditer(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])", message):
        try:
            values.append(str(ipaddress.ip_address(match.group(0))))
        except ValueError:
            continue
    return tuple(_dedupe(values))


def _extract_domains(message: str) -> tuple[str, ...]:
    domains: list[str] = []
    scrubbed = re.sub(r"https?://[^\s]+", " ", message, flags=re.IGNORECASE)
    # Extract from the full sentence instead of relying on whitespace tokens.
    # Operators commonly enter Chinese text such as "授权测试目标：example.test。";
    # the adjacent punctuation should not block task creation.
    domain_pattern = re.compile(
        r"(?<![A-Za-z0-9@._-])"
        r"(\*\.)?"
        r"((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
        r"[A-Za-z][A-Za-z0-9-]{1,62})"
        r"(?![A-Za-z0-9._-])",
        flags=re.IGNORECASE,
    )
    for match in domain_pattern.finditer(scrubbed):
        cleaned = match.group(2).rstrip(".").lower()
        if _is_ipv4(cleaned) or _looks_like_cidr(cleaned):
            continue
        domains.append(cleaned)
    return tuple(_dedupe(domains))


def _extract_ports(message: str) -> tuple[int, ...]:
    ports: list[int] = []
    for match in re.finditer(r":(\d{1,5})(?!\d)", message):
        port = int(match.group(1))
        if 1 <= port <= 65535:
            ports.append(port)
    for match in re.finditer(r"(?:端口|ports?|端口号)\s*[:：]?\s*([0-9,\s/、，]+)", message, flags=re.IGNORECASE):
        for part in re.split(r"[,，/、\s]+", match.group(1)):
            if part.isdigit():
                port = int(part)
                if 1 <= port <= 65535:
                    ports.append(port)
    for match in re.finditer(r"\b(\d{1,5})/(?:tcp|udp)\b", message, flags=re.IGNORECASE):
        port = int(match.group(1))
        if 1 <= port <= 65535:
            ports.append(port)
    return tuple(_dedupe_ints(ports))


def _candidate_tokens(message: str) -> tuple[str, ...]:
    return tuple(token.strip().strip("`") for token in re.split(r"[\s,，;；]+", message) if token.strip())


def _target_port_adjacent(message: str, target_value: str, port: int) -> bool:
    target_index = message.find(target_value)
    port_index = message.find(str(port))
    if target_index < 0 or port_index < 0:
        return False
    return abs(target_index - port_index) <= len(target_value) + 24


def _normalize_url_for_intake(raw_url: str) -> str:
    parsed = urlsplit(raw_url)
    scheme = (parsed.scheme or "https").lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    port = _safe_port(parsed.port)
    netloc = host
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{host}:{port}"
    return f"{scheme}://{netloc}{parsed.path or '/'}" + (f"?{parsed.query}" if parsed.query else "")


def _safe_port(port: int | None) -> int | None:
    if port is None:
        return None
    return port if 1 <= port <= 65535 else None


def _looks_like_asn(value: str) -> bool:
    return bool(re.fullmatch(r"AS\s*\d+", value.strip(), flags=re.IGNORECASE))


def _normalize_asn(value: str) -> str:
    digits = re.sub(r"\D", "", value)
    return f"AS{int(digits)}"


def _looks_like_cidr(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
        return "/" in value
    except ValueError:
        return False


def _is_ipv4(value: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(value), ipaddress.IPv4Address)
    except ValueError:
        return False


def _has_domain_scope(targets: Sequence[OperatorIntakeTarget]) -> bool:
    return any(target.target_type in {"root_domain", "url"} for target in targets)


def _looks_like_lab_request(message: str) -> bool:
    lowered = message.lower()
    return any(word in lowered for word in ("lab", "靶场", "本地", "内网", "授权实验", "open_mode"))


def _new_engagement_id() -> str:
    return f"eng_{uuid4().hex[:20]}"


def _normalized_goal(message: str) -> str:
    return " ".join(message.split())


def _operator_objectives(request: OperatorIntakeRequest, intake_route: AgentIntakeRoute) -> str:
    """Return the durable objective for an intake-created engagement.

    The Web composer sends the operator's natural-language request in
    ``message`` and frequently leaves the structured ``objectives`` field
    empty. Scope, Host state, and downstream contracts all consume the
    structured field, so it must retain the normalized goal rather than
    silently falling back to an unrestricted objective set.
    """

    explicit = " ".join(request.objectives.split())
    message = " ".join(request.message.split())
    explicit_scope = ObjectiveScope.parse(explicit)
    # A generic "complete a full assessment" objective must not erase concrete
    # classes named in the operator's message. A genuinely explicit objective
    # such as "only validate CSRF; do not test other classes" still wins.
    if explicit and not explicit_scope.explicit:
        message_scope = ObjectiveScope.parse(message)
        if message_scope.explicit:
            return message[:4000].rstrip()
    for value in (request.objectives, intake_route.normalized_goal, request.message):
        normalized = " ".join(value.split())
        if normalized:
            return normalized[:4000].rstrip()
    return ""


def _cache_key(message: str, role: str) -> str:
    return f"intake:{role}:{_sha256(_normalized_goal(message))[:20]}"


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _dedupe(values: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for raw in values:
        value = str(raw).strip()
        if not value or value in seen:
            continue
        seen.add(value)
        ordered.append(value)
    return ordered


def _dedupe_ints(values: Iterable[int | None]) -> list[int]:
    seen: set[int] = set()
    ordered: list[int] = []
    for raw in values:
        if raw is None or raw in seen:
            continue
        seen.add(raw)
        ordered.append(raw)
    return ordered


def _dedupe_targets(targets: Iterable[OperatorIntakeTarget]) -> list[OperatorIntakeTarget]:
    by_key: dict[tuple[str, str, int | None], OperatorIntakeTarget] = {}
    for target in targets:
        key = (target.target_type, target.value, target.port)
        by_key.setdefault(key, target)
    return list(by_key.values())


def _dedupe_discoveries(discoveries: Iterable[DiscoveredAsset]) -> list[DiscoveredAsset]:
    by_key: dict[tuple[str, str], DiscoveredAsset] = {}
    for discovery in discoveries:
        by_key.setdefault((discovery.asset_type.value, discovery.value.lower()), discovery)
    return list(by_key.values())
