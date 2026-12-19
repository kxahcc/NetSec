from __future__ import annotations

import hashlib
import ipaddress
import re
from collections.abc import Callable, Mapping
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field

from .langchain_adapters import AgentFrameworkDependencyError, build_prompt_template


IntakeStartPhase = Literal[
    "asset_discovery",
    "scope_confirmation",
    "web_surface_assessment",
    "host_pentest_direct_review",
]
IntakeIntent = Literal[
    "external_asset_discovery",
    "web_surface_assessment",
    "direct_host_pentest_review",
    "mixed_or_unclear",
]
IntakeTargetType = Literal["root_domain", "cidr", "asn", "ip", "url", "service"]
IntakeRouterBackend = Literal[
    "llm_structured",
    "deterministic_fallback",
    "invalid_llm_fallback",
    "operator_override",
    "deterministic_direct_host",
]


class AgentIntakeTargetHint(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    target_type: IntakeTargetType
    value: str
    host: str = ""
    port: int | None = Field(default=None, ge=1, le=65535)
    scheme: str = ""
    path: str = ""
    service_name: str = ""
    confidence: float = Field(default=0.75, ge=0.0, le=1.0)
    evidence: str = ""


class AgentIntakeDecisionEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["netsec.agent_intake_decision_envelope/1"] = "netsec.agent_intake_decision_envelope/1"
    decision_owner: Literal["llm_supervisor", "operator_override", "deterministic_fallback"] = "deterministic_fallback"
    decision_backend: IntakeRouterBackend = "deterministic_fallback"
    llm_first: bool = False
    fallback_used: bool = True
    prompt_fingerprint: str = ""
    allowed_decision_space: tuple[str, ...] = (
        "asset_discovery",
        "scope_confirmation",
        "web_surface_assessment",
        "host_pentest_direct_review",
    )
    context_inputs: tuple[str, ...] = (
        "operator_message",
        "candidate_target_facts",
        "role_model_profile",
        "knowledge_skill_snapshot",
        "scope_policy_snapshot",
    )
    target_lock_summary: tuple[str, ...] = Field(default_factory=tuple)
    platform_invariants: tuple[str, ...] = (
        "operator_scope_confirmation_required",
        "target_locked_to_supplied_or_approved_assets",
        "evidence_claims_need_target_bound_refs",
        "high_risk_execution_requires_explicit_gate",
    )
    reasoning_trace: tuple[str, ...] = Field(default_factory=tuple)
    repair_hint: str = ""


class AgentIntakeRoute(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["netsec.agent_intake_route/1"] = "netsec.agent_intake_route/1"
    message_hash: str
    normalized_goal: str
    router_backend: IntakeRouterBackend
    recommended_start_phase: IntakeStartPhase
    recommended_agent_role: Literal["supervisor", "web_asset_intelligence", "host_pentest"]
    inferred_intent: IntakeIntent
    target_hints: tuple[AgentIntakeTargetHint, ...] = Field(default_factory=tuple)
    extracted_ports: tuple[int, ...] = Field(default_factory=tuple)
    service_hints: tuple[str, ...] = Field(default_factory=tuple)
    routing_confidence: float = Field(default=0.65, ge=0.0, le=1.0)
    requires_scope_confirmation: bool = True
    should_seed_candidate_assets: bool = True
    direct_host_requires_web_assessment: bool = False
    decision_envelope: AgentIntakeDecisionEnvelope = Field(default_factory=AgentIntakeDecisionEnvelope)
    llm_prompt_fingerprint: str = ""
    reasoning_summary: str = ""
    route_factors: tuple[str, ...] = Field(default_factory=tuple)
    warnings: tuple[str, ...] = Field(default_factory=tuple)
    blockers: tuple[str, ...] = Field(default_factory=tuple)
    next_actions: tuple[str, ...] = Field(default_factory=tuple)


LLMIntakeRouter = Callable[[str, dict[str, Any]], dict[str, Any]]

# The LLM output is a lenient overlay on the deterministic route.  Targets,
# ports and the decision envelope stay contract-clean from the deterministic
# extractor; only these decision fields are adopted from the model so a stray
# extra key or a slightly different target array cannot discard the whole LLM
# interpretation.
_LLM_ROUTE_OVERLAY_FIELDS = frozenset(
    {
        "recommended_start_phase",
        "recommended_agent_role",
        "inferred_intent",
        "extracted_ports",
        "service_hints",
        "routing_confidence",
        "requires_scope_confirmation",
        "should_seed_candidate_assets",
        "direct_host_requires_web_assessment",
        "reasoning_summary",
        "route_factors",
        "warnings",
        "blockers",
        "next_actions",
    }
)

_START_PHASES = (
    "asset_discovery",
    "scope_confirmation",
    "web_surface_assessment",
    "host_pentest_direct_review",
)
_AGENT_ROLES = ("supervisor", "web_asset_intelligence", "host_pentest")
_INTENTS = (
    "external_asset_discovery",
    "web_surface_assessment",
    "direct_host_pentest_review",
    "mixed_or_unclear",
)
_STRING_LIST_OVERLAY_FIELDS = ("service_hints", "route_factors", "warnings", "blockers", "next_actions")
_BOOL_OVERLAY_FIELDS = (
    "requires_scope_confirmation",
    "should_seed_candidate_assets",
    "direct_host_requires_web_assessment",
)
_REJECTED = object()


def _coerce_overlay(raw: Mapping[str, Any] | None) -> tuple[dict[str, Any], list[str]]:
    """Adopt each usable overlay field on its own merits.

    The overlay used to be merged as-is and validated as one object, so a single
    un-coercible value (a percentage confidence, a bare string where a list was
    expected, a phase name with different spelling) discarded the model's entire
    intake interpretation and silently fell back to the deterministic route -
    the ``invalid_llm_fallback`` seen on a real run.  Each field is converted
    here; only the fields that cannot be understood are dropped, and they are
    named in a warning so the operator can see what was ignored.
    """

    overlay: dict[str, Any] = {}
    rejected: list[str] = []
    for key, value in (raw or {}).items():
        if key not in _LLM_ROUTE_OVERLAY_FIELDS or value is None:
            continue
        converted = _coerce_overlay_field(key, value)
        if converted is _REJECTED:
            rejected.append(str(key))
            continue
        overlay[str(key)] = converted
    return overlay, rejected


def _coerce_overlay_field(key: str, value: Any) -> Any:
    if key == "recommended_start_phase":
        return _coerce_literal(value, _START_PHASES)
    if key == "recommended_agent_role":
        return _coerce_literal(value, _AGENT_ROLES)
    if key == "inferred_intent":
        return _coerce_literal(value, _INTENTS)
    if key == "routing_confidence":
        try:
            confidence = float(value)
        except (TypeError, ValueError):
            return _REJECTED
        if 1.0 < confidence <= 100.0:
            confidence = confidence / 100.0
        return min(1.0, max(0.0, confidence))
    if key == "extracted_ports":
        ports: list[int] = []
        for item in value if isinstance(value, (list, tuple)) else (value,):
            try:
                port = int(str(item).strip())
            except (TypeError, ValueError):
                continue
            if 1 <= port <= 65535 and port not in ports:
                ports.append(port)
        return tuple(ports) if ports else _REJECTED
    if key in _STRING_LIST_OVERLAY_FIELDS:
        items = value if isinstance(value, (list, tuple)) else (value,)
        texts = tuple(str(item).strip() for item in items if str(item).strip())
        return texts if texts else _REJECTED
    if key in _BOOL_OVERLAY_FIELDS:
        return _coerce_bool(value)
    return str(value)


def _coerce_literal(value: Any, allowed: tuple[str, ...]) -> Any:
    text = str(value or "").strip().lower()
    return text if text in allowed else _REJECTED


def _coerce_bool(value: Any) -> Any:
    if isinstance(value, bool):
        return value
    text = str(value or "").strip().lower()
    if text in {"true", "yes", "1"}:
        return True
    if text in {"false", "no", "0"}:
        return False
    return _REJECTED


def route_operator_intake(
    message: str,
    *,
    preferred_start_phase: IntakeStartPhase | Literal["auto"] = "auto",
    llm_router: LLMIntakeRouter | None = None,
    response_language: Literal["zh-CN", "en-US"] = "en-US",
) -> AgentIntakeRoute:
    """Classify an operator's natural-language entry request.

    The intended production path is LLM-first: an optional structured LLM
    caller interprets the operator's natural-language intent and returns this
    contract. Deterministic extraction is deliberately kept as a fallback and
    normalization aid for offline Windows development, unit tests, invalid
    model output, and target-lock validation; it is not the product's primary
    decision engine.
    """

    normalized = _normalize(message)
    prompt, prompt_fingerprint = _router_prompt(normalized, response_language=response_language)
    fallback = _deterministic_route(
        normalized,
        preferred_start_phase=preferred_start_phase,
        backend="deterministic_fallback",
        prompt_fingerprint=prompt_fingerprint,
        response_language=response_language,
    )
    if preferred_start_phase != "auto":
        route = fallback.model_copy(update={"router_backend": "operator_override"})
        return route.model_copy(update={"decision_envelope": _decision_envelope_for_route(route)})
    if llm_router is None:
        return fallback
    if _is_unambiguous_direct_host_route(fallback):
        route = fallback.model_copy(
            update={
                "router_backend": "deterministic_direct_host",
                "route_factors": (
                    *fallback.route_factors,
                    "unambiguous_direct_host_fast_path",
                ),
            }
        )
        return route.model_copy(update={"decision_envelope": _decision_envelope_for_route(route)})
    try:
        raw = llm_router(prompt, _json_schema_hint())
        overlay, rejected_fields = _coerce_overlay(raw)
        route = AgentIntakeRoute.model_validate(
            {
                **fallback.model_dump(mode="python"),
                **overlay,
                "message_hash": _sha256(normalized),
                "normalized_goal": normalized,
                "router_backend": "llm_structured",
                "llm_prompt_fingerprint": prompt_fingerprint,
            }
        )
        if rejected_fields:
            route = route.model_copy(
                update={
                    "warnings": (
                        *route.warnings,
                        (
                            f"LLM intake router 的以下字段无法解析，已忽略：{', '.join(sorted(rejected_fields))}。"
                            if response_language == "zh-CN"
                            else f"LLM intake router fields ignored as unparseable: {', '.join(sorted(rejected_fields))}."
                        ),
                    )
                }
            )
        if not route.target_hints:
            llm_targets = _coerce_target_hints((raw or {}).get("target_hints"))
            if llm_targets:
                route = route.model_copy(update={"target_hints": llm_targets})
    except Exception as exc:
        route = fallback.model_copy(
            update={
                "router_backend": "invalid_llm_fallback",
                "warnings": (
                    *fallback.warnings,
                    (
                        f"LLM intake router 输出无效，已使用 deterministic fallback：{type(exc).__name__}。"
                        if response_language == "zh-CN"
                        else (
                            "LLM intake router output was invalid; deterministic fallback used: "
                            f"{type(exc).__name__}: {str(exc)[:200]}"
                        )
                    ),
                ),
            }
        )
        return route.model_copy(update={"decision_envelope": _decision_envelope_for_route(route)})
    return _safety_patch_route(route, fallback=fallback, response_language=response_language)


def _coerce_target_hints(value: Any) -> tuple[AgentIntakeTargetHint, ...] | None:
    """Validate LLM target hints while tolerating stray/malformed entries.

    Only known fields are kept so ``extra="forbid"`` cannot discard the whole
    hint array because of one extra key.
    """

    if not isinstance(value, list):
        return None
    cleaned: list[AgentIntakeTargetHint] = []
    allowed_fields = set(AgentIntakeTargetHint.model_fields)
    for item in value:
        if not isinstance(item, dict):
            continue
        try:
            cleaned.append(
                AgentIntakeTargetHint.model_validate(
                    {key: item[key] for key in allowed_fields if key in item}
                )
            )
        except Exception:  # noqa: BLE001 - one bad hint must not drop the rest.
            continue
    return tuple(cleaned) if cleaned else None


def _is_unambiguous_direct_host_route(route: AgentIntakeRoute) -> bool:
    """Whether target-lock alone already determines the direct Host route."""

    targets = route.target_hints
    return bool(
        route.recommended_start_phase == "host_pentest_direct_review"
        and targets
        and all(target.target_type in {"ip", "service"} for target in targets)
        and "explicit_direct_host_terms" in route.route_factors
    )


def _deterministic_route(
    message: str,
    *,
    preferred_start_phase: IntakeStartPhase | Literal["auto"],
    backend: IntakeRouterBackend,
    prompt_fingerprint: str,
    response_language: Literal["zh-CN", "en-US"],
) -> AgentIntakeRoute:
    targets = _extract_target_hints(message)
    ports = tuple(_dedupe_ints(target.port for target in targets if target.port))
    service_hints = tuple(_dedupe(_extract_service_words(message)))
    start_phase, factors = _start_phase(message, targets=targets, preferred=preferred_start_phase)
    warnings = list(_warnings(message, targets=targets, start_phase=start_phase, response_language=response_language))
    blockers: list[str] = []
    if not targets:
        blockers.append(
            "未识别到域名、CIDR、ASN、URL、IP 或 service 目标。"
            if response_language == "zh-CN"
            else "No domain, CIDR, ASN, URL, IP, or service target was recognized."
        )
    route = AgentIntakeRoute(
        message_hash=_sha256(message),
        normalized_goal=message,
        router_backend=backend,
        recommended_start_phase=start_phase,
        recommended_agent_role=_agent_role(start_phase),
        inferred_intent=_intent(start_phase),
        target_hints=targets,
        extracted_ports=ports,
        service_hints=service_hints,
        routing_confidence=_confidence(targets, factors=factors, blockers=blockers),
        llm_prompt_fingerprint=prompt_fingerprint,
        reasoning_summary=_reasoning_summary(start_phase, targets=targets, factors=factors),
        route_factors=tuple(factors),
        warnings=tuple(warnings),
        blockers=tuple(blockers),
        next_actions=_next_actions(start_phase),
    )
    return route.model_copy(update={"decision_envelope": _decision_envelope_for_route(route)})


def _safety_patch_route(
    route: AgentIntakeRoute,
    *,
    fallback: AgentIntakeRoute,
    response_language: Literal["zh-CN", "en-US"] = "en-US",
) -> AgentIntakeRoute:
    target_hints = route.target_hints or fallback.target_hints
    phase = route.recommended_start_phase
    warnings = list(route.warnings)
    blockers = list(route.blockers)
    factors = list(route.route_factors)
    if any(target.target_type in {"ip", "service"} for target in target_hints):
        warnings.append(
            "直接 IP/service 输入在用户确认前保持为 candidate scope。"
            if response_language == "zh-CN"
            else "Direct IP/service input must remain candidate scope until operator confirmation."
        )
        factors.append("direct_ip_or_service_hint")
    if any(target.target_type in {"cidr", "asn"} for target in target_hints) and phase == "host_pentest_direct_review":
        phase = "asset_discovery"
        warnings.append(
            "CIDR/ASN 输入已回退到 asset_discovery；Host 深测需要用户选择已批准目标。"
            if response_language == "zh-CN"
            else "CIDR/ASN input was routed back to asset_discovery; Host deep testing requires selected approved targets."
        )
        factors.append("cidr_asn_host_route_repaired")
    if not target_hints:
        blockers.append(
            "LLM 路由后没有可用的已验证目标线索。"
            if response_language == "zh-CN"
            else "No validated target hints were available after LLM routing."
        )
    patched = route.model_copy(
        update={
            "recommended_start_phase": phase,
            "recommended_agent_role": _agent_role(phase),
            "inferred_intent": _intent(phase),
            "target_hints": target_hints,
            "extracted_ports": tuple(_dedupe_ints([*route.extracted_ports, *fallback.extracted_ports])),
            "service_hints": tuple(_dedupe([*route.service_hints, *fallback.service_hints])),
            "requires_scope_confirmation": True,
            "should_seed_candidate_assets": True,
            "direct_host_requires_web_assessment": False,
            "route_factors": tuple(_dedupe(factors)),
            "warnings": tuple(_dedupe(warnings)),
            "blockers": tuple(_dedupe(blockers)),
            "next_actions": _next_actions(phase),
        }
    )
    return patched.model_copy(update={"decision_envelope": _decision_envelope_for_route(patched)})


def _decision_envelope_for_route(route: AgentIntakeRoute) -> AgentIntakeDecisionEnvelope:
    backend = route.router_backend
    owner: Literal["llm_supervisor", "operator_override", "deterministic_fallback"]
    if backend == "llm_structured":
        owner = "llm_supervisor"
    elif backend == "operator_override":
        owner = "operator_override"
    elif backend == "invalid_llm_fallback":
        # The model attempted the decision but its structured response could
        # not be accepted, so the deterministic router ultimately owned the
        # user-visible route. Keep the failed model path in decision_backend
        # for diagnostics without presenting it as a fourth decision owner.
        owner = "deterministic_fallback"
    else:
        owner = "deterministic_fallback"
    fallback_used = backend in {"deterministic_fallback", "invalid_llm_fallback"}
    trace = tuple(
        _dedupe(
            [
                f"backend={backend}",
                f"phase={route.recommended_start_phase}",
                f"role={route.recommended_agent_role}",
                f"intent={route.inferred_intent}",
                f"confidence={route.routing_confidence:.2f}",
                *route.route_factors,
            ]
        )
    )
    return AgentIntakeDecisionEnvelope(
        decision_owner=owner,
        decision_backend=backend,
        llm_first=backend == "llm_structured",
        fallback_used=fallback_used,
        prompt_fingerprint=route.llm_prompt_fingerprint,
        target_lock_summary=tuple(f"{target.target_type}:{target.value}" for target in route.target_hints[:8]),
        reasoning_trace=trace,
        repair_hint=(
            "Configure a Supervisor model route and retry planning if deterministic fallback was not intended."
            if backend == "deterministic_fallback"
            else (
                "Inspect model JSON output and retry; deterministic fallback preserved target-lock semantics."
                if backend == "invalid_llm_fallback"
                else "Review confirmation cards, then commit the plan or adjust the operator request."
            )
        ),
    )


def _router_prompt(message: str, *, response_language: Literal["zh-CN", "en-US"] = "en-US") -> tuple[str, str]:
    language_instruction = (
        "Use Simplified Chinese for user-facing summaries, warnings, next actions, and confirmation rationale; keep technical identifiers unchanged."
        if response_language == "zh-CN"
        else "Use English for user-facing summaries, warnings, next actions, and confirmation rationale; keep technical identifiers unchanged."
    )
    template = (
        "You are the NetSec Agent V2 intake supervisor. Interpret the operator's natural-language request as an experienced red-team lead.\n"
        "Return only JSON matching schema netsec.agent_intake_route/1.\n"
        f"Response language policy: {language_instruction}\n"
        "Choose one starting phase from: asset_discovery, scope_confirmation, web_surface_assessment, host_pentest_direct_review.\n"
        "Use your judgement from the requested target shape, intent, risk, and any supplied ports/services:\n"
        "- asset_discovery is usually appropriate for root domains, organizations, CIDR/ASN ranges, or broad external-entry discovery.\n"
        "- web_surface_assessment is usually appropriate for URLs, Web/API/admin/login/path exploration, and non-destructive Web validation.\n"
        "- host_pentest_direct_review is appropriate when the operator gives an exact known IP/host service target such as IP, IP:port, or a concrete service and wants Host Pentest depth.\n"
        "Direct Host review does not require a prior Web assessment; it still requires target/scope confirmation and must stay locked to the explicit target(s).\n"
        "Operator request: {message}"
    )
    try:
        prompt = build_prompt_template(template).invoke({"message": message})
        text = prompt.to_string() if hasattr(prompt, "to_string") else str(prompt)
    except AgentFrameworkDependencyError:
        text = template.format(message=message)
    return text, _sha256(text)


def _json_schema_hint() -> dict[str, Any]:
    return {
        "schema_version": "netsec.agent_intake_route/1",
        "recommended_start_phase": ["asset_discovery", "scope_confirmation", "web_surface_assessment", "host_pentest_direct_review"],
        "target_hints": "list of root_domain/cidr/asn/ip/url/service hints with host/port/scheme/service_name/confidence",
        "safety": "scope confirmation is always required; direct host routes do not require Web assessment, but must stay target-locked to explicit operator supplied host/IP/port targets",
    }


def _extract_target_hints(message: str) -> tuple[AgentIntakeTargetHint, ...]:
    targets: list[AgentIntakeTargetHint] = []
    consumed_hosts: set[str] = set()
    for raw_url in _extract_urls(message):
        parsed = urlsplit(raw_url)
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host:
            continue
        consumed_hosts.add(host)
        try:
            parsed_port = parsed.port
        except ValueError:
            # Shell URL templates (for example ``http://host:9100$u/``) are
            # command text, not operator-approved target identities. Reject the
            # hint instead of crashing intake before scope confirmation.
            continue
        port = parsed_port if parsed_port and 1 <= parsed_port <= 65535 else None
        targets.append(
            AgentIntakeTargetHint(
                target_type="url",
                value=_normalize_url(raw_url),
                host=host,
                port=port,
                scheme=(parsed.scheme or "https").lower(),
                path=parsed.path or "/",
                confidence=0.95,
                evidence="Explicit URL in operator request.",
            )
        )
        if port:
            targets.append(
                AgentIntakeTargetHint(
                    target_type="service",
                    value=f"{host}:{port}",
                    host=host,
                    port=port,
                    scheme=(parsed.scheme or "").lower(),
                    confidence=0.86,
                    evidence="URL included explicit port.",
                )
            )
    cidrs = _extract_cidrs(message)
    for cidr in cidrs:
        targets.append(AgentIntakeTargetHint(target_type="cidr", value=cidr, confidence=0.96, evidence="CIDR notation present."))
    for asn in _extract_asns(message):
        targets.append(AgentIntakeTargetHint(target_type="asn", value=asn, confidence=0.96, evidence="ASN notation present."))
    ports = _extract_ports(message)
    for ip in _extract_ips(message):
        if any(ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False) for cidr in cidrs):
            continue
        adjacent_ports = tuple(port for port in ports if _adjacent(message, ip, str(port)))
        port = adjacent_ports[0] if adjacent_ports else (ports[0] if len(ports) == 1 else None)
        targets.append(
            AgentIntakeTargetHint(
                target_type="ip",
                value=ip,
                host=ip,
                port=port,
                service_name=_service_name_near(message, ip, port),
                confidence=0.92,
                evidence="Explicit IP address in operator request.",
            )
        )
    for domain in _extract_domains(message):
        if domain in consumed_hosts:
            continue
        adjacent_ports = tuple(port for port in ports if _adjacent(message, domain, str(port)))
        port = adjacent_ports[0] if adjacent_ports else None
        targets.append(
            AgentIntakeTargetHint(
                target_type="root_domain",
                value=domain,
                host=domain,
                port=port,
                service_name=_service_name_near(message, domain, port),
                confidence=0.82,
                evidence="Domain-like target in operator request.",
            )
        )
    for target in tuple(targets):
        if target.target_type in {"ip", "root_domain"} and target.port:
            targets.append(
                AgentIntakeTargetHint(
                    target_type="service",
                    value=f"{target.value}:{target.port}",
                    host=target.value,
                    port=target.port,
                    service_name=target.service_name,
                    confidence=0.84,
                    evidence="Port appeared adjacent to host/IP target.",
                )
            )
    return tuple(_dedupe_targets(targets))


def _start_phase(
    message: str,
    *,
    targets: tuple[AgentIntakeTargetHint, ...],
    preferred: IntakeStartPhase | Literal["auto"],
) -> tuple[IntakeStartPhase, list[str]]:
    if preferred != "auto":
        return preferred, ["operator_preferred_start_phase"]
    lowered = message.lower()
    compact = re.sub(r"\s+", "", lowered)
    factors: list[str] = []
    # An explicit direct-Host instruction outranks generic vocabulary that may
    # appear inside a negation ("do not run the Stage 1 Web surface lane").
    direct_host_terms = (
        "directhost",
        "hostpentestdirect",
        "directlyenterhost",
        "donotrunstage1",
        "notrunstage1",
        "skipstage1",
        "直接进入host",
        "不运行stage1",
        "不跑stage1",
        "跳过stage1",
    )
    if any(term in compact for term in direct_host_terms) and any(
        target.target_type in {"ip", "service"} for target in targets
    ):
        return "host_pentest_direct_review", [
            "explicit_direct_host_terms",
            "explicit_ip_or_service",
        ]
    # Target type is stronger evidence than vocabulary.  A concrete URL is a Web
    # surface by definition, and the generic words "asset"/"recon"/"discovery"
    # appear in almost every operator request -- letting them win sent a
    # URL-target engagement to ``asset_discovery`` first (r9, after the LLM router
    # timed out) even though the operator asked for Web work.  Only an explicit
    # discovery phrasing keeps a URL-target request on the discovery lane.
    if any(target.target_type == "url" for target in targets) and not any(
        target.target_type in {"cidr", "asn"} for target in targets
    ):
        discovery_only_terms = (
            "subdomain",
            "asset discovery",
            "discover assets",
            "attack surface",
            "recon only",
            "only recon",
            "enumerate",
            "\u5b50\u57df\u540d",
            "\u8d44\u4ea7\u6536\u96c6",
            "\u8d44\u4ea7\u53d1\u73b0",
        )
        if _contains_any(lowered, discovery_only_terms):
            factors.append("explicit_discovery_terms_with_url_target")
            return "asset_discovery", factors
        web_terms = (
            "web",
            "api",
            "admin",
            "login",
            "path",
            "crawl",
            "nuclei",
            "vulnerab",
            "\u6f0f\u6d1e",
            "\u540e\u53f0",
            "\u767b\u5f55",
            "\u8def\u5f84",
            "\u722c\u53d6",
            "\u6293\u53d6",
            "\u63a5\u53e3",
        )
        factors.append(
            "url_target_with_web_terms" if _contains_any(lowered, web_terms) else "url_target"
        )
        return "web_surface_assessment", factors
    if _contains_any(lowered, ("subdomain", "asset", "asm", "recon", "discovery", "attack surface", "资产", "子域", "收集", "发现", "外部入口")):
        factors.append("asset_discovery_terms")
        return "asset_discovery", factors
    if _contains_any(lowered, ("web", "api", "admin", "login", "path", "crawl", "nuclei", "后台", "登录", "路径", "爬取", "弱配置")):
        factors.append("web_surface_terms")
        return "web_surface_assessment", factors
    if _contains_any(lowered, ("metasploit", "poc", "rce", "shell", "exploit", "service", "port", "端口", "服务", "利用")):
        factors.append("host_or_exploit_terms")
        if any(target.target_type in {"ip", "service"} for target in targets):
            factors.append("explicit_ip_or_service")
            return "host_pentest_direct_review", factors
        return "web_surface_assessment", factors
    if any(target.target_type in {"cidr", "asn"} for target in targets):
        factors.append("cidr_or_asn_scope")
        return "asset_discovery", factors
    if any(target.target_type == "url" for target in targets):
        factors.append("url_target")
        return "web_surface_assessment", factors
    if any(target.target_type in {"ip", "service"} for target in targets):
        factors.append("explicit_ip_or_service")
        return "host_pentest_direct_review", factors
    return "asset_discovery", ["default_external_entry"]


def _warnings(
    message: str,
    *,
    targets: tuple[AgentIntakeTargetHint, ...],
    start_phase: IntakeStartPhase,
    response_language: Literal["zh-CN", "en-US"] = "en-US",
) -> tuple[str, ...]:
    warnings: list[str] = []
    if any(target.target_type in {"ip", "service"} for target in targets):
        warnings.append(
            "直接 IP/service 输入会先成为候选 scope；Host 执行仍需要批准和 handoff。"
            if response_language == "zh-CN"
            else "Direct IP/service input becomes candidate scope first; Host execution still requires approval and handoff."
        )
    if start_phase == "host_pentest_direct_review":
        warnings.append(
            "直接 Host 路径从 review/handoff planning 开始，不会立即进入利用执行。"
            if response_language == "zh-CN"
            else "Direct Host route starts at review/handoff planning, not immediate exploitation."
        )
    if any(target.target_type == "url" and target.path not in {"", "/"} for target in targets):
        warnings.append(
            "URL path 是攻击面线索，不代表授权范围扩大或漏洞成立。"
            if response_language == "zh-CN"
            else "URL path is a surface hint, not authorization expansion or vulnerability proof."
        )
    return tuple(warnings)


def _reasoning_summary(start_phase: IntakeStartPhase, *, targets: tuple[AgentIntakeTargetHint, ...], factors: list[str]) -> str:
    target_summary = ", ".join(f"{target.target_type}:{target.value}" for target in targets[:6]) or "no target"
    return f"Routed to {start_phase} from factors={', '.join(factors) or 'none'} and targets={target_summary}."


def _confidence(targets: tuple[AgentIntakeTargetHint, ...], *, factors: list[str], blockers: list[str]) -> float:
    if blockers:
        return 0.2
    base = 0.55 + min(0.25, len(targets) * 0.06) + min(0.15, len(factors) * 0.05)
    if any(target.confidence >= 0.95 for target in targets):
        base += 0.05
    return min(0.98, base)


def _agent_role(start_phase: IntakeStartPhase) -> Literal["supervisor", "web_asset_intelligence", "host_pentest"]:
    if start_phase == "host_pentest_direct_review":
        return "host_pentest"
    if start_phase in {"asset_discovery", "web_surface_assessment"}:
        return "web_asset_intelligence"
    return "supervisor"


def _intent(start_phase: IntakeStartPhase) -> IntakeIntent:
    if start_phase == "asset_discovery":
        return "external_asset_discovery"
    if start_phase == "web_surface_assessment":
        return "web_surface_assessment"
    if start_phase == "host_pentest_direct_review":
        return "direct_host_pentest_review"
    return "mixed_or_unclear"


def _next_actions(start_phase: IntakeStartPhase) -> tuple[str, ...]:
    if start_phase == "asset_discovery":
        return ("confirm_scope", "run_passive_discovery", "approve_assets", "run_web_surface_assessment")
    if start_phase == "web_surface_assessment":
        return ("confirm_scope", "approve_assets", "run_safe_web_probe", "review_web_candidates", "select_stage2_targets")
    if start_phase == "host_pentest_direct_review":
        return ("confirm_scope", "approve_direct_target", "prepare_host_handoff", "start_host_run_after_gate")
    return ("confirm_scope", "clarify_goal")


def _extract_urls(message: str) -> tuple[str, ...]:
    return tuple(_dedupe(match.group(0).rstrip(".,;，。；)") for match in re.finditer(r"https?://[^\s,，。；)）]+", message, re.I)))


def _extract_cidrs(message: str) -> tuple[str, ...]:
    cidrs: list[str] = []
    for token in _tokens(message):
        if "/" not in token:
            continue
        try:
            cidrs.append(str(ipaddress.ip_network(token, strict=False)))
        except ValueError:
            continue
    return tuple(_dedupe(cidrs))


def _extract_asns(message: str) -> tuple[str, ...]:
    return tuple(_dedupe(f"AS{int(re.sub(r'\\D', '', match.group(0)))}" for match in re.finditer(r"\bAS\s*\d+\b", message, re.I)))


def _extract_ips(message: str) -> tuple[str, ...]:
    ips: list[str] = []
    for match in re.finditer(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])", message):
        try:
            ips.append(str(ipaddress.ip_address(match.group(0))))
        except ValueError:
            continue
    return tuple(_dedupe(ips))


def _extract_domains(message: str) -> tuple[str, ...]:
    scrubbed = re.sub(r"https?://[^\s]+", " ", message, flags=re.I)
    domains: list[str] = []
    for token in _tokens(scrubbed):
        cleaned = token.strip(".:,;，。；()（）[]【】'\"`")
        if "." not in cleaned or "/" in cleaned or "@" in cleaned:
            continue
        if _is_ip_or_cidr(cleaned):
            continue
        if re.fullmatch(r"[A-Za-z0-9_*.-]+\.[A-Za-z][A-Za-z0-9.-]{1,62}", cleaned):
            domains.append(cleaned.lstrip("*.").rstrip(".").lower())
    return tuple(_dedupe(domains))


def _extract_ports(message: str) -> tuple[int, ...]:
    ports: list[int] = []
    for match in re.finditer(r":(\d{1,5})(?!\d)", message):
        value = int(match.group(1))
        if 1 <= value <= 65535:
            ports.append(value)
    for match in re.finditer(r"\b(?:port|ports|端口)\s*[:：]?\s*([0-9,，、\s]+)", message, re.I):
        for part in re.split(r"[,，、\s]+", match.group(1)):
            if part.isdigit() and 1 <= int(part) <= 65535:
                ports.append(int(part))
    for match in re.finditer(r"\b(\d{1,5})/(?:tcp|udp)\b", message, re.I):
        value = int(match.group(1))
        if 1 <= value <= 65535:
            ports.append(value)
    return tuple(_dedupe_ints(ports))


def _extract_service_words(message: str) -> tuple[str, ...]:
    known = ("http", "https", "ssh", "smb", "rdp", "ftp", "mysql", "postgres", "redis", "tomcat", "jenkins", "nginx", "apache")
    lowered = message.lower()
    return tuple(word for word in known if re.search(rf"\b{re.escape(word)}\b", lowered))


def _service_name_near(message: str, host: str, port: int | None) -> str:
    services = _extract_service_words(message)
    if not services:
        return ""
    if port is None:
        return services[0]
    port_index = message.find(str(port))
    for service in services:
        service_index = message.lower().find(service)
        if service_index >= 0 and port_index >= 0 and abs(service_index - port_index) <= 32:
            return service
    return services[0]


def _normalize_url(raw_url: str) -> str:
    parsed = urlsplit(raw_url)
    scheme = (parsed.scheme or "https").lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    try:
        parsed_port = parsed.port
    except ValueError:
        return ""
    port = parsed_port if parsed_port and 1 <= parsed_port <= 65535 else None
    netloc = host
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{host}:{port}"
    return f"{scheme}://{netloc}{parsed.path or '/'}" + (f"?{parsed.query}" if parsed.query else "")


def _adjacent(message: str, left: str, right: str) -> bool:
    left_index = message.find(left)
    right_index = message.find(right)
    return left_index >= 0 and right_index >= 0 and abs(left_index - right_index) <= len(left) + 32


def _contains_any(value: str, needles: tuple[str, ...]) -> bool:
    return any(needle in value for needle in needles)


def _is_ip_or_cidr(value: str) -> bool:
    try:
        if "/" in value:
            ipaddress.ip_network(value, strict=False)
        else:
            ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _tokens(message: str) -> tuple[str, ...]:
    return tuple(token.strip().strip("`") for token in re.split(r"[\s,，;；]+", message) if token.strip())


def _dedupe_targets(targets: list[AgentIntakeTargetHint]) -> list[AgentIntakeTargetHint]:
    by_key: dict[tuple[str, str, int | None], AgentIntakeTargetHint] = {}
    for target in targets:
        by_key.setdefault((target.target_type, target.value, target.port), target)
    return list(by_key.values())


def _dedupe(values: Any) -> tuple[str, ...]:
    seen: set[str] = set()
    result: list[str] = []
    for raw in values or ():
        value = str(raw or "").strip()
        if not value or value in seen:
            continue
        seen.add(value)
        result.append(value)
    return tuple(result)


def _dedupe_ints(values: Any) -> tuple[int, ...]:
    seen: set[int] = set()
    result: list[int] = []
    for raw in values or ():
        if raw is None:
            continue
        value = int(raw)
        if value in seen:
            continue
        seen.add(value)
        result.append(value)
    return tuple(result)


def _normalize(message: str) -> str:
    return " ".join(message.strip().split())


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()
