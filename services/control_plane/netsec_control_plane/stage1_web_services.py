from __future__ import annotations
# ruff: noqa: E402

import hashlib
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from typing import Any, Sequence
from urllib.parse import urlparse
from .event_emitter import emit_control_plane_event
from netsec_v2_contracts import (
    AgentEvent,
    AssetRelation,
    Asset,
    AssetType,
    AssetStatus,
    CandidateFinding,
    EvidenceReference,
    RelationType,
    WebSurface,
    endpoint_origin,
)
from netsec_web_intel_agent import (
    WebSurfaceProbeRunResult,
    normalize_technology_tokens,
)
from . import asset_graph_projection as _asset_graph_projection
from .agent_context_service import (
    MAX_OBLIGATION_CLASSES_FOR_SKILLS as MAX_OBLIGATION_CLASSES_FOR_SKILLS,
    _CORE_STEPS_HEADINGS as _CORE_STEPS_HEADINGS,
    _KNOWLEDGE_BOOTSTRAP_CACHE_LIMIT as _KNOWLEDGE_BOOTSTRAP_CACHE_LIMIT,
    _KNOWLEDGE_BOOTSTRAP_CACHE_MAX_AGE_SECONDS as _KNOWLEDGE_BOOTSTRAP_CACHE_MAX_AGE_SECONDS,
    _KNOWLEDGE_OWNER_CTX as _KNOWLEDGE_OWNER_CTX,
    _PLATFORM_PHASE_NODES as _PLATFORM_PHASE_NODES,
    _SKILL_FAMILY_RULES as _SKILL_FAMILY_RULES,
    _agent_allowed_state_transitions as _agent_allowed_state_transitions,
    _agent_autonomy_mode as _agent_autonomy_mode,
    _agent_context_fingerprint as _agent_context_fingerprint,
    _agent_context_knowledge as _agent_context_knowledge,
    _agent_context_request_with_engagement_language as _agent_context_request_with_engagement_language,
    _agent_context_request_with_intake_defaults as _agent_context_request_with_intake_defaults,
    _agent_context_skills as _agent_context_skills,
    _agent_framework_node_for_phase as _agent_framework_node_for_phase,
    _agent_role_stage as _agent_role_stage,
    _agent_scoped_web_assessment_response as _agent_scoped_web_assessment_response,
    _agent_transition_evidence as _agent_transition_evidence,
    _auto_forced_skill_refs as _auto_forced_skill_refs,
    _autonomy_mode_for_context_plan as _autonomy_mode_for_context_plan,
    _bounded_int as _bounded_int,
    _build_agent_context_response as _build_agent_context_response,
    _build_agent_context_response_impl as _build_agent_context_response_impl,
    _build_agent_guidance_policy as _build_agent_guidance_policy,
    _build_agent_knowledge_query as _build_agent_knowledge_query,
    _build_agent_prompt_brief as _build_agent_prompt_brief,
    _build_agent_safety_policy as _build_agent_safety_policy,
    _build_flow_state as _build_flow_state,
    _build_framework_context_assembly as _build_framework_context_assembly,
    _collect_tool_result_envelopes as _collect_tool_result_envelopes,
    _compact_event_text as _compact_event_text,
    _compact_payload_preview as _compact_payload_preview,
    _context_cache_snapshot as _context_cache_snapshot,
    _context_invalidation_signals as _context_invalidation_signals,
    _coverage_from_web_assessment_events as _coverage_from_web_assessment_events,
    _dedupe_preserve_order as _dedupe_preserve_order,
    _dedupe_terms as _dedupe_terms,
    _engagement_skill_selection as _engagement_skill_selection,
    _external_mcp_server_index as _external_mcp_server_index,
    _extract_skill_core_steps as _extract_skill_core_steps,
    _framework_web_assessment_id as _framework_web_assessment_id,
    _host_run_context_sort_key as _host_run_context_sort_key,
    _knowledge_bootstrap_cache as _knowledge_bootstrap_cache,
    _knowledge_bootstrap_cache_lock as _knowledge_bootstrap_cache_lock,
    _knowledge_bootstrap_degraded_until as _knowledge_bootstrap_degraded_until,
    _knowledge_hit_source_id as _knowledge_hit_source_id,
    _latest_intake_is_direct_host as _latest_intake_is_direct_host,
    _latest_operator_intake_event as _latest_operator_intake_event,
    _mcp_offline_alternative_warnings as _mcp_offline_alternative_warnings,
    _mission_knowledge_selection as _mission_knowledge_selection,
    _normalize_tool_result_envelope_lifecycle as _normalize_tool_result_envelope_lifecycle,
    _open_obligation_classes as _open_obligation_classes,
    _operator_conversation_tail as _operator_conversation_tail,
    _operator_conversation_turn_for_event as _operator_conversation_turn_for_event,
    _operator_event_role as _operator_event_role,
    _operator_event_summary as _operator_event_summary,
    _operator_intake_history_response as _operator_intake_history_response,
    _operator_intake_plan_from_event as _operator_intake_plan_from_event,
    _operator_intake_reusable_summaries as _operator_intake_reusable_summaries,
    _payload_list as _payload_list,
    _payload_str as _payload_str,
    _prompt_injection_warnings as _prompt_injection_warnings,
    _recorded_tool_manifest_hash as _recorded_tool_manifest_hash,
    _resolve_agent_role as _resolve_agent_role,
    _scope_events_for_agent_context as _scope_events_for_agent_context,
    _scope_roots_from_event as _scope_roots_from_event,
    _search_agent_knowledge as _search_agent_knowledge,
    _select_agent_context_assets as _select_agent_context_assets,
    _select_agent_host_run as _select_agent_host_run,
    _selected_knowledge_hits as _selected_knowledge_hits,
    _skill_body_preview as _skill_body_preview,
    _skill_keyword_matches as _skill_keyword_matches,
    _skill_name_from_ref as _skill_name_from_ref,
    _skill_path_under as _skill_path_under,
    _skill_resource_summaries as _skill_resource_summaries,
    _skill_resource_summary as _skill_resource_summary,
    _stale_skill_reference_warnings as _stale_skill_reference_warnings,
    _strip_yaml_frontmatter as _strip_yaml_frontmatter,
    _tool_catalog_manifest_hash as _tool_catalog_manifest_hash,
    _tool_result_envelope_summary as _tool_result_envelope_summary,
    _tool_result_is_refreshable_success as _tool_result_is_refreshable_success,
    _tool_result_lifecycle_key as _tool_result_lifecycle_key,
    _tool_result_lineage_matches_context as _tool_result_lineage_matches_context,
    _tool_result_matches_context as _tool_result_matches_context,
    _unique_terms as _unique_terms,
    _web_assessment_response as _web_assessment_response,
    _without_host_stage_materialization_sync_events as _without_host_stage_materialization_sync_events,
    _work_order_classes_from_events as _work_order_classes_from_events,
)
from .store import (
    ControlPlaneStore,
    WebAssessmentRecord,
)
from .app_models import (
    AgentContextResponse,
    Stage1AssetCluster,
    Stage1AttackPathView,
    Stage1CandidatePath,
    Stage1CorrelationResponse,
    Stage1Recommendation,
    Stage1RecommendationResponse,
)


# Stage1 web correlation and probe services moved from app_helpers.

_dedupe_asset_relations = _asset_graph_projection._dedupe_asset_relations


_passive_discovery_relations_from_events = (
    _asset_graph_projection._passive_discovery_relations_from_events
)


def _merge_contract_rows(existing: Iterable[Any], incoming: Iterable[Any], *, key: str) -> tuple[Any, ...]:
    merged: dict[str, Any] = {}
    for row in (*tuple(existing), *tuple(incoming)):
        row_key = str(getattr(row, key, "") or "").strip()
        if row_key:
            merged[row_key] = row
    return tuple(merged.values())


def _candidate_claim_identity(row: Any) -> str:
    """Identity of a *claim*, not of the row that happens to carry it.

    ``finding_id`` is minted per assessment, so merging by it appends the same
    real-world candidate every time the surface is re-assessed: measured on the
    r11 acceptance run, 61 committed candidate findings were only **37 unique**
    claims -- 13 identities were duplicated, contributing 24 extra rows (+39%)
    that then inflated coverage, risk summaries and the report.

    The claim identity is what the judgement ledger keys on -- target + input +
    class -- so the same tuple is one claim no matter how many times it is
    re-described.  Rows without a target fall back to their own id, which is the
    only identity they have.
    """

    def _field(name: str) -> Any:
        return row.get(name) if isinstance(row, Mapping) else getattr(row, name, "")

    raw_url = str(_field("url") or _field("endpoint") or "").strip()
    parsed = urlparse(raw_url if "//" in raw_url else f"//{raw_url}")
    url = (parsed.netloc or raw_url).casefold() + (parsed.path or "").rstrip("/").casefold()
    category = str(_field("category") or _field("vulnerability_class") or "").strip().casefold()
    # Surface parsers name the same reachable login surface "login-interface";
    # the deterministic surface mapper names the testable claim "auth". They
    # are one Host proof obligation for the same URL, method and input.
    category = {
        "login-interface": "auth",
        "login_form": "auth",
    }.get(category, category)
    if not url:
        return str(_field("finding_id") or "").strip().casefold()
    param = str(_field("param") or "").strip().casefold()
    method = str(_field("method") or "").strip().upper()
    return f"{url.casefold()}|{method}|{param}|{category}"


def _merge_candidate_findings(
    existing: Iterable[Any],
    incoming: Iterable[Any],
) -> tuple[Any, ...]:
    """Merge candidate findings by claim identity, keeping the existing row.

    The row that is already committed keeps its ``finding_id`` (evidence that
    cited the old id stays resolvable) and gains the new row's evidence refs and
    any field it was missing.  A restatement therefore *enriches* one claim
    instead of adding another.
    """

    merged: dict[str, Any] = {}
    for row in (*tuple(existing), *tuple(incoming)):
        identity = _candidate_claim_identity(row)
        if not identity:
            continue
        current = merged.get(identity)
        if current is None:
            merged[identity] = row
            continue
        incoming_refs = tuple(getattr(row, "evidence_refs", ()) or ())
        existing_refs = tuple(getattr(current, "evidence_refs", ()) or ())
        updates: dict[str, Any] = {}
        union_refs = tuple(dict.fromkeys((*existing_refs, *incoming_refs)))
        if union_refs != existing_refs:
            updates["evidence_refs"] = union_refs
        for field in ("title", "validation_plan", "param", "method", "channel_type"):
            if not getattr(current, field, "") and getattr(row, field, ""):
                updates[field] = getattr(row, field)
        if updates:
            try:
                merged[identity] = current.model_copy(update=updates)
            except Exception:  # noqa: BLE001 - a merge must never drop the row
                merged[identity] = current
    return tuple(merged.values())


def _merge_agent_web_surfaces(current: WebSurface, incoming: WebSurface) -> WebSurface:
    # Model-authored assessment rows spell the same component in several ways
    # ("Apache 2.4.25", "Apache/2.4.25 (Debian)").  Canonicalise before merging
    # so the inventory shows a name/version pair instead of raw strings, and so
    # two spellings of one component do not become two entries.
    merged_technologies, _technology_signals = normalize_technology_tokens(
        (*current.technologies, *incoming.technologies)
    )
    return WebSurface(
        urls=_dedupe_preserve_order((*current.urls, *incoming.urls)),
        observed_paths=_dedupe_preserve_order((*current.observed_paths, *incoming.observed_paths)),
        api_endpoints=_dedupe_preserve_order((*current.api_endpoints, *incoming.api_endpoints)),
        admin_interfaces=_dedupe_preserve_order((*current.admin_interfaces, *incoming.admin_interfaces)),
        login_interfaces=_dedupe_preserve_order((*current.login_interfaces, *incoming.login_interfaces)),
        exposure_signals=_dedupe_preserve_order((*current.exposure_signals, *incoming.exposure_signals)),
        technologies=merged_technologies,
        waf=incoming.waf or current.waf,
        cdn=incoming.cdn or current.cdn,
        services=_dedupe_preserve_order((*current.services, *incoming.services)),
        service_observations=_merge_contract_rows(
            current.service_observations,
            incoming.service_observations,
            key="service_id",
        ),
        screenshots=_merge_contract_rows(current.screenshots, incoming.screenshots, key="evidence_id"),
    )


def _derive_asset_web_coverage(
    assets: Iterable[Asset],
    assessment: WebAssessmentRecord | None,
    *,
    probe_run: WebSurfaceProbeRunResult | None = None,
) -> dict[str, str]:
    """Map approved Web/domain assets to a per-asset Stage 1 coverage status.

    Status values: live (observed HTTP service), waf_blocked (challenge page /
    WAF-class failure), no_response (attempted but no live observation),
    uncovered (approved but not yet probed).  The map is informational and
    drives progress display and chunked re-probing, never a vulnerability
    verdict.
    """

    observations = assessment.web_surface.service_observations if assessment is not None else ()
    assessed_ids = set(assessment.asset_ids) if assessment is not None else set()
    failed_by_asset: dict[str, tuple[str, ...]] = {}
    if probe_run is not None:
        for result in probe_run.asset_results:
            reasons = tuple(
                str(f.failure_category or f.failure_reason or "").lower()
                for f in result.command_failures
            )
            if reasons:
                failed_by_asset[result.asset_id] = reasons
    coverage: dict[str, str] = {}
    for asset in assets:
        if asset.asset_type not in {AssetType.ROOT_DOMAIN, AssetType.SUBDOMAIN, AssetType.URL}:
            continue
        value = asset.value.lower()
        matched = tuple(
            obs
            for obs in observations
            if str(obs.host or "").lower() == value or value in str(obs.url or "").lower()
        )
        if matched:
            if any(obs.status_code == 202 and not obs.technologies for obs in matched):
                coverage[asset.asset_id] = "waf_blocked"
            else:
                coverage[asset.asset_id] = "live"
            continue
        reasons = failed_by_asset.get(asset.asset_id, ())
        if any("waf" in reason or "challenge" in reason or "202" in reason for reason in reasons):
            coverage[asset.asset_id] = "waf_blocked"
        elif asset.asset_id in assessed_ids or reasons:
            coverage[asset.asset_id] = "no_response"
        else:
            coverage[asset.asset_id] = "uncovered"
    return coverage


def _asset_attention_score(asset: Asset) -> int:
    """Backend twin of the frontend attention heuristic (low 0-1 / mid 2-3 / high >=4)."""

    flags = set(asset.risk_flags)
    weights = {
        "waf": 2,
        "shared_ip": 2,
        "third_party_saas": 2,
        "cdn": 1,
        "cloud_shared_infra": 1,
        "wildcard_dns": 1,
        "direct_ip_scope": 1,
        "email_delegation_netease": 1,
        "probe_inconclusive": 1,
    }
    score = sum(weight for flag, weight in weights.items() if flag in flags)
    # Only a *recorded* low-ownership judgement adds caution.  "unknown" used to add a point to
    # every asset -- nothing in the platform ever sets ownership_confidence (C.57), so that term
    # was a constant wearing the clothes of a score.
    if asset.ownership_confidence.value == "low":
        score += 1
    return score


def _build_stage1_recommendations(
    store: ControlPlaneStore,
    engagement_id: str,
) -> Stage1RecommendationResponse:
    from .stage1_prioritisation import latest_prioritisation

    decided = latest_prioritisation(store.list_events(engagement_id))
    assets = tuple(
        asset
        for asset in store.list_assets(engagement_id)
        if asset.status is AssetStatus.APPROVED
        and asset.asset_type in {AssetType.ROOT_DOMAIN, AssetType.SUBDOMAIN, AssetType.URL}
    )
    assessment = store.get_web_assessment(engagement_id)
    observations = assessment.web_surface.service_observations if assessment is not None else ()
    live_by_asset: dict[str, int] = {}
    surface_hints_by_asset: dict[str, set[str]] = {}
    for observation in observations:
        host = str(observation.host or "").lower()
        url = str(observation.url or "").lower()
        for asset in assets:
            value = asset.value.lower()
            if value == host or value in url:
                live_by_asset[asset.asset_id] = live_by_asset.get(asset.asset_id, 0) + 1
                lowered_url = url or f"{observation.scheme or 'http'}://{host}"
                if any(token in lowered_url for token in ("login", "signin", "sso", "auth")):
                    surface_hints_by_asset.setdefault(asset.asset_id, set()).add("login_surface")
                if any(token in lowered_url for token in ("/api", "swagger", "graphql", "openapi")):
                    surface_hints_by_asset.setdefault(asset.asset_id, set()).add("api_surface")
                if any(token in lowered_url for token in ("admin", "manage", "console")):
                    surface_hints_by_asset.setdefault(asset.asset_id, set()).add("admin_surface")
                if any(token in lowered_url for token in ("upload", "attach", "file")):
                    surface_hints_by_asset.setdefault(asset.asset_id, set()).add("upload_surface")
    rows: list[tuple[int, int, str, Asset, set[str]]] = []
    for asset in assets:
        score = _asset_attention_score(asset)
        live = live_by_asset.get(asset.asset_id, 0)
        if live == 0:
            continue
        rows.append((score, live, asset.value, asset, surface_hints_by_asset.get(asset.asset_id, set())))
    rows.sort(key=lambda row: (-row[0], -row[1], row[2]))
    recommendations = tuple(
        Stage1Recommendation(
            asset_id=row[3].asset_id,
            value=row[3].value,
            asset_type=row[3].asset_type.value,
            attention_score=row[0],
            attention_level=(
                str(decided[row[3].asset_id].priority)  # model judgement wins
                if row[3].asset_id in decided
                else "high" if row[0] >= 4 else "mid" if row[0] >= 2 else "low"
            ),
            live_service_count=row[1],
            reasons=tuple(
                reason
                for reason in (
                    *((decided[row[3].asset_id].reason,) if row[3].asset_id in decided else ()),
                    *(
                        f"risk_flag:{flag}"
                        for flag in sorted(row[3].risk_flags)[:3]
                    ),
                    "live_http" if row[1] else "",
                    *sorted(row[4]),
                )
                if reason
            ),
            source="model" if row[3].asset_id in decided else "rule-fallback",
            reason=(decided[row[3].asset_id].reason if row[3].asset_id in decided else ""),
            evidence_ref_count=(
                len(decided[row[3].asset_id].evidence_refs) if row[3].asset_id in decided else 0
            ),
        )
        for row in rows[:10]
    )
    return Stage1RecommendationResponse(
        engagement_id=engagement_id,
        recommendations=recommendations,
        generated_at=datetime.now(timezone.utc),
    )


def _validation_plan_for_finding(finding: CandidateFinding) -> dict[str, Any] | None:
    """Describe the validation gap without prescribing a class-specific command.

    Stage 1 knows a surface and possibly a class, not the target-specific
    mechanism or effect that would prove it.  Selecting a tool here would make
    the platform decide before the model observes the application's behaviour,
    and would silently omit classes the table does not know.
    """

    channel = (finding.channel_type or "").strip().lower()
    category = (finding.category or "").strip().lower()
    if not (channel or category):
        return None
    return {
        "channel_type": channel or category,
        "phase": "capability_directed_validation",
        "selection_policy": (
            "derive_mechanism_and_effect_from_observation_then_choose_from_live_tool_catalog"
        ),
    }


def _with_validation_plans(
    findings: Iterable[CandidateFinding],
    *,
    surface: WebSurface | None = None,
) -> tuple[CandidateFinding, ...]:
    out: list[CandidateFinding] = []
    for finding in findings:
        enriched = _enrich_finding_channel(finding, surface=surface)
        plan = _validation_plan_for_finding(finding)
        updated = enriched.model_copy(update={"validation_plan": plan}) if plan else enriched
        out.append(updated)
    return tuple(out)


def _enrich_finding_channel(
    finding: CandidateFinding,
    *,
    surface: WebSurface | None,
) -> CandidateFinding:
    """Fill concrete channel details for interface-level findings.

    The LLM often reports ``login-interface`` / ``admin-interface`` without
    channel_type/url/method.  The deterministic Web surface already recorded
    the exact URLs, so bind them here to produce usable Stage 2 work orders.
    """

    if surface is None or (finding.url and finding.channel_type):
        return finding
    mapping = {
        "login-interface": ("login_interfaces", "login_form", "GET"),
        "admin-interface": ("admin_interfaces", "admin_panel", "GET"),
        "api-endpoint": ("api_endpoints", "api", "GET"),
        "upload-endpoint": ("upload_endpoints", "upload", "POST"),
    }
    row = mapping.get(str(finding.category or "").lower())
    if row is None:
        return finding
    field_name, channel_type, method = row
    candidates = tuple(str(item) for item in (getattr(surface, field_name, ()) or ()))
    if not candidates and not finding.url:
        return finding
    return finding.model_copy(
        update={
            "url": finding.url or (candidates[0] if candidates else ""),
            "channel_type": finding.channel_type or channel_type,
            "method": finding.method or method,
            "param": finding.param or "",
        }
    )


def _build_stage1_correlations(
    store: ControlPlaneStore,
    engagement_id: str,
) -> Stage1CorrelationResponse:
    """Deterministic ASM correlation: shared IP/tech clusters, WAF fronts,
    exposure groups and candidate attack paths feeding Stage 2."""

    assets = tuple(
        asset
        for asset in store.list_assets(engagement_id)
        if asset.status is AssetStatus.APPROVED
    )
    by_id = {asset.asset_id: asset for asset in assets}
    assessment = store.get_web_assessment(engagement_id)
    observations = assessment.web_surface.service_observations if assessment is not None else ()
    web_asset_by_host = {
        str(asset.value or "").strip().lower(): asset.asset_id
        for asset in assets
        if asset.asset_type in {AssetType.ROOT_DOMAIN, AssetType.SUBDOMAIN, AssetType.URL}
    }
    # A URL asset's value is "http://host:port/", but every caller looks it up by *host* (from an
    # observation or a finding URL), so the plain value map never matched a URL-typed asset --
    # and a single-URL engagement is exactly the case where the correlation section then looked
    # empty no matter how many findings the run produced.  Index the parsed host and the
    # host:port as well.
    web_asset_by_endpoint: dict[tuple[str, str], str] = {}
    for asset in assets:
        if asset.asset_type not in {AssetType.ROOT_DOMAIN, AssetType.SUBDOMAIN, AssetType.URL}:
            continue
        raw = str(asset.value or "").strip().lower()
        if not raw:
            continue
        parsed = urlparse(raw if "://" in raw else f"http://{raw}")
        host = str(parsed.hostname or "").lower()
        if not host:
            continue
        port = str(parsed.port or (443 if parsed.scheme == "https" else 80))
        web_asset_by_host.setdefault(host, asset.asset_id)
        web_asset_by_endpoint.setdefault((host, port), asset.asset_id)

    def asset_id_for_host(host: str, port: int | str | None = None) -> str | None:
        normalized = str(host or "").lower()
        if not normalized:
            return None
        if port is not None and str(port):
            matched = web_asset_by_endpoint.get((normalized, str(port)))
            if matched:
                return matched
        return web_asset_by_host.get(normalized)

    resolved_ip: dict[str, str] = {}
    for event in store.list_events(engagement_id):
        if event.event_type != "passive_discovery.completed":
            continue
        raw_relations = event.payload.get("relations") if isinstance(event.payload, dict) else None
        if not isinstance(raw_relations, (list, tuple)):
            continue
        for item in raw_relations:
            if not isinstance(item, dict):
                continue
            try:
                relation = AssetRelation.model_validate(item)
            except ValueError:
                continue
            if relation.relation_type is not RelationType.RESOLVES_TO:
                continue
            source = by_id.get(relation.from_asset_id)
            if source is None:
                continue
            to_asset = by_id.get(relation.to_asset_id)
            if to_asset is not None and to_asset.asset_type is AssetType.IP:
                ip_value = to_asset.value
            elif relation.to_asset_id.startswith("ip:"):
                ip_value = relation.to_asset_id[3:]
            else:
                continue
            resolved_ip.setdefault(source.asset_id, ip_value)

    clusters: list[Stage1AssetCluster] = []
    ip_groups: dict[str, list[str]] = {}
    for asset_id, ip_value in resolved_ip.items():
        ip_groups.setdefault(ip_value, []).append(asset_id)
    for ip_value, members in sorted(ip_groups.items(), key=lambda item: -len(item[1])):
        if len(members) < 2:
            continue
        clusters.append(
            Stage1AssetCluster(
                cluster_type="shared_ip",
                key=ip_value,
                member_count=len(members),
                member_asset_ids=tuple(members),
                representative_value=by_id[members[0]].value,
                note="多个资产解析到同一 IP：建议同簇代表主机深测，其余按关联标记。",
            )
        )

    tech_groups: dict[str, list[str]] = {}
    for observation in observations:
        asset_id = asset_id_for_host(observation.host, observation.port)
        if asset_id is None:
            continue
        for technology in observation.technologies:
            tech_groups.setdefault(technology, []).append(asset_id)
    for technology, members in sorted(tech_groups.items(), key=lambda item: -len(item[1])):
        unique_members = tuple(dict.fromkeys(members))
        if len(unique_members) < 2:
            continue
        clusters.append(
            Stage1AssetCluster(
                cluster_type="shared_tech",
                key=technology,
                member_count=len(unique_members),
                member_asset_ids=unique_members,
                representative_value=by_id[unique_members[0]].value,
                note="同一技术栈：同版本组件可复用 CVE/指纹验证计划。",
            )
        )

    roots = tuple(asset for asset in assets if asset.asset_type is AssetType.ROOT_DOMAIN)

    def root_for(value: str) -> str:
        for root in roots:
            if value == root.value or value.endswith(f".{root.value}"):
                return root.value
        return ""

    waf_members: dict[str, list[str]] = {}
    for asset in assets:
        if asset.web_coverage != "waf_blocked":
            continue
        root = root_for(asset.value)
        if not root:
            continue
        waf_members.setdefault(root, []).append(asset.asset_id)
    for root, members in sorted(waf_members.items(), key=lambda item: -len(item[1])):
        if len(members) < 2:
            continue
        clusters.append(
            Stage1AssetCluster(
                cluster_type="waf_front",
                key=root,
                member_count=len(members),
                member_asset_ids=tuple(members),
                representative_value=root,
                note="同一根域下多个子域被 WAF/反爬前置：建议先确认绕过通道或改从源站/API 入口探测。",
            )
        )

    exposure_groups: dict[str, list[str]] = {
        "login": [],
        "api": [],
        "admin": [],
        "upload": [],
    }
    for observation in observations:
        asset_id = asset_id_for_host(observation.host, observation.port)
        if asset_id is None:
            continue
        lowered_url = str(observation.url or "").lower()
        if any(token in lowered_url for token in ("login", "signin", "sso", "auth")):
            exposure_groups["login"].append(asset_id)
        if any(token in lowered_url for token in ("/api", "swagger", "graphql", "openapi")):
            exposure_groups["api"].append(asset_id)
        if any(token in lowered_url for token in ("admin", "manage", "console")):
            exposure_groups["admin"].append(asset_id)
        if any(token in lowered_url for token in ("upload", "attach", "file")):
            exposure_groups["upload"].append(asset_id)
    for kind, members in exposure_groups.items():
        unique_members = tuple(dict.fromkeys(members))
        if not unique_members:
            continue
        clusters.append(
            Stage1AssetCluster(
                cluster_type="exposure",
                key=kind,
                member_count=len(unique_members),
                member_asset_ids=unique_members,
                representative_value=by_id[unique_members[0]].value,
                note=f"暴露面 {kind}：建议作为 Stage 2 验证优先级输入。",
            )
        )

    candidate_paths: list[Stage1CandidatePath] = []
    from .stage1_prioritisation import latest_prioritisation

    # The agent may name a unit by asset id, finding id or URL; one lookup table serves all three.
    decided_by_unit = latest_prioritisation(store.list_events(engagement_id))
    if assessment is not None:
        for finding in assessment.candidate_findings:
            if not (finding.url and finding.channel_type):
                continue
            parsed_finding_url = urlparse(str(finding.url))
            host = str(parsed_finding_url.hostname or "").lower()
            asset_id = asset_id_for_host(host, parsed_finding_url.port)
            if asset_id is None:
                continue
            asset = by_id[asset_id]
            plan = finding.validation_plan or {}
            decided = (
                decided_by_unit.get(finding.finding_id)
                or decided_by_unit.get(str(finding.url or ""))
                or decided_by_unit.get(asset_id)
            )
            candidate_paths.append(
                Stage1CandidatePath(
                    path_id=f"path:{finding.finding_id}",
                    asset_id=asset_id,
                    asset_value=asset.value,
                    service=str(plan.get("tool") or ""),
                    channel_type=finding.channel_type,
                    finding_id=finding.finding_id,
                    finding_title=finding.title,
                    url=finding.url,
                    # How to validate a finding is a strategy decision: when the mapping agent
                    # recorded its own plan, that is what the console shows; otherwise the
                    # platform's fixed mapping answers and the reading says so.
                    validation_tool=(
                        "、".join(decided.validation_tools)
                        if decided is not None and decided.validation_tools
                        else str(plan.get("tool") or "")
                    ),
                    # The gate is the mapping agent's decision, and nothing else.  Reading it back
                    # from the stored plan kept a platform constant alive in old records: the
                    # template used to write "manual_review" for every class, so a finished
                    # open-mode run showed 「人工审核模式」 on every candidate path (measured
                    # 2026-09-20 in a real browser).
                    gate=(decided.validation_gate if decided is not None else ""),
                    attention_score=_asset_attention_score(asset),
                    source="model" if decided is not None else "rule-fallback",
                    validation_rationale=(decided.validation_rationale if decided is not None else ""),
                )
            )
    return Stage1CorrelationResponse(
        engagement_id=engagement_id,
        clusters=tuple(clusters),
        candidate_paths=tuple(sorted(candidate_paths, key=lambda path: -path.attention_score)[:30]),
        attack_paths=tuple(
            Stage1AttackPathView(
                path_id=path.path_id,
                title=path.title,
                priority=path.priority,
                confidence=path.confidence,
                rationale=path.rationale,
                chain=tuple(f"{step.kind}:{step.value}" for step in path.chain),
                validation_sequence=tuple(
                    f"{step.tool} ({step.gate})" for step in path.validation_sequence
                ),
            )
            for path in (assessment.attack_paths if assessment is not None else ())
        ),
        generated_at=datetime.now(timezone.utc),
    )


def _asset_graph_sync_payload(
    store: ControlPlaneStore,
    engagement_id: str,
) -> dict[str, Any]:
    assets = tuple(store.list_assets(engagement_id))
    assessment = store.get_web_assessment(engagement_id)
    observations = assessment.web_surface.service_observations if assessment is not None else ()
    tech_by_asset: dict[str, list[str]] = {}
    for observation in observations:
        host = str(observation.host or "").lower()
        for asset in assets:
            if asset.value.lower() == host:
                tech_by_asset.setdefault(asset.asset_id, []).extend(observation.technologies)
    relations = list(_passive_discovery_relations_from_events(store.list_events(engagement_id)))
    if assessment is not None:
        relations.extend(assessment.relations)
    relations = _dedupe_asset_relations(relations)
    asset_rows = [
        {
            "asset_id": asset.asset_id,
            "asset_type": asset.asset_type.value,
            "value": asset.value,
            "status": asset.status.value,
            "ownership_confidence": asset.ownership_confidence.value,
            "risk_flags": list(asset.risk_flags),
            "web_coverage": asset.web_coverage,
            "attention_score": _asset_attention_score(asset),
            "technologies": list(dict.fromkeys(tech_by_asset.get(asset.asset_id, ()))),
        }
        for asset in assets
    ]
    finding_rows = [
        {
            "finding_id": finding.finding_id,
            "title": finding.title,
            "category": finding.category,
            "channel_type": finding.channel_type,
            "url": finding.url,
            "param": finding.param,
            "method": finding.method,
            "severity_signal": finding.severity_signal,
            "validation_tool": str((finding.validation_plan or {}).get("tool") or ""),
        }
        for finding in (assessment.candidate_findings if assessment is not None else ())
    ]
    return {
        "engagement_id": engagement_id,
        "assets": asset_rows,
        "relations": [relation.model_dump(mode="json") for relation in relations],
        "services": [observation.model_dump(mode="json") for observation in observations],
        "findings": finding_rows,
        "attack_paths": [
            path.model_dump(mode="json")
            for path in (assessment.attack_paths if assessment is not None else ())
        ],
    }


def _successful_web_surface_evidence_refs(
    probe_run: WebSurfaceProbeRunResult,
) -> tuple[EvidenceReference, ...]:
    if probe_run.tool_result_envelopes:
        return tuple(
            ref
            for envelope in probe_run.tool_result_envelopes
            if str(envelope.status or "").lower() in {"succeeded", "success", "ok"}
            for ref in envelope.evidence_refs
        )
    if not probe_run.command_failures:
        return probe_run.evidence_refs
    return ()


def _asm_candidate_finding_id(category: str, value: str) -> str:
    digest = hashlib.sha256(f"{category}:{value}".encode("utf-8")).hexdigest()[:12]
    return f"candidate:asm-{category}-{digest}"


def _derive_candidate_findings_from_web_surface(surface: WebSurface) -> tuple[CandidateFinding, ...]:
    """Project actionable web-surface observations to stable attack channels.

    The model web_surface agent may leave only raw observations. Login/admin/
    upload/API endpoints and exposure signals are actionable channels: they name
    a place the Host lane can probe and therefore need a stable identity. This
    function is an identity projection, not a vulnerability judgement.

    Technology, WAF and CDN fingerprints stay in ``WebSurface`` and the handoff's
    service facts. They are context for L2 hypothesis generation; automatically
    turning them into proof obligations made "WAF: None" and a version banner
    consume the same validation budget as an injection point.
    """
    findings: list[CandidateFinding] = []

    def add(url: str, category: str, channel_type: str, title: str) -> None:
        findings.append(
            CandidateFinding(
                finding_id=_asm_candidate_finding_id(category, url),
                title=title,
                category=category,
                severity_signal="info",
                stage_cap="l3_candidate",
                channel_type=channel_type,
                url=url,
                method="GET",
            )
        )

    for url in surface.login_interfaces or ():
        add(url, "auth", "login_form", f"Login/SSO interface discovered: {url}")
    for url in surface.admin_interfaces or ():
        add(url, "access_control", "admin_interface", f"Admin interface discovered: {url}")
    for url in surface.upload_endpoints or ():
        add(url, "file_upload", "upload_endpoint", f"Upload endpoint discovered: {url}")
    for url in surface.api_endpoints or ():
        add(url, "info_disclosure", "api_endpoint", f"API endpoint discovered: {url}")
    for signal in surface.exposure_signals or ():
        add(signal, "info_disclosure", "exposure_signal", f"Exposure signal: {signal}")
    return tuple(findings)


MAX_RECORDED_INPUT_POINTS = 200


def _first_url_in_argv(argv: Any) -> str:
    for token in argv or ():
        text = str(token or "").strip()
        if text.startswith(("http://", "https://")):
            return text
    return ""


def _derive_probe_input_points(probe_run: Any) -> tuple[Any, ...]:
    """Input points the Stage 1 probe actually observed.

    Two sources, both from the probe's own output: the HTML it fetched (forms,
    upload controls, token fields) and the URLs it saw (query parameters).
    Everything is bounded and de-duplicated by the surface model's unit key so
    the recorded payload stays small and cannot double-count.
    """

    from netsec_web_intel_agent.surface_inputs import (
        SurfaceInput,
        build_input_inventory,
        inputs_from_url,
    )

    documents: list[tuple[str, str]] = []
    raw_responses: list[tuple[str, str]] = []
    for result in getattr(probe_run, "command_results", ()) or ():
        stdout = str(getattr(result, "stdout", "") or "")
        endpoint = _first_url_in_argv(getattr(getattr(result, "command", None), "argv", ()))
        if not endpoint:
            continue
        lowered = stdout.lower()
        if "<form" in lowered:
            documents.append((endpoint, stdout))
        if "set-cookie:" in lowered:
            raw_responses.append((endpoint, stdout))
    urls: list[str] = []
    surface = getattr(probe_run, "web_surface", None)
    for value in getattr(surface, "urls", ()) or ():
        urls.append(str(value))
    for result in getattr(probe_run, "command_results", ()) or ():
        endpoint = _first_url_in_argv(getattr(getattr(result, "command", None), "argv", ()))
        if endpoint:
            urls.append(endpoint)

    collected: list[SurfaceInput] = []
    collected.extend(
        build_input_inventory(
            urls=urls,
            documents=documents,
            raw_responses=raw_responses,
        )
    )
    if not collected:
        for url in urls:
            collected.extend(inputs_from_url(url))
    seen: set[tuple[str, str, str, str]] = set()
    bounded: list[SurfaceInput] = []
    for item in collected:
        if item.unit_key in seen:
            continue
        seen.add(item.unit_key)
        bounded.append(item)
        if len(bounded) >= MAX_RECORDED_INPUT_POINTS:
            break
    return tuple(bounded)


def _input_points_from_web_surface(surface: Any) -> tuple[Any, ...]:
    """Input points a *worker* assessment implies.

    The coverage read model (``reporting._recorded_input_points`` →
    ``build_input_coverage`` / ``build_class_coverage`` / ``applicability``)
    reads ``input_points`` from the ``web_surface.assessed`` payload, but only
    the deterministic probe path ever wrote them.  An assessment committed from
    a worker's structured output -- the path every production run takes --
    recorded none, so input coverage would read 0 no matter how many forms,
    parameters and upload controls the worker had actually seen.

    Only what the surface itself reports is used: the URLs it observed and the
    paths/endpoints it recorded.  Nothing is guessed from names, and there is no
    HTML here (a worker report carries no raw documents); the probe path remains
    the source for form/upload detail.
    """

    from netsec_web_intel_agent.surface_inputs import (  # noqa: PLC0415 - optional extra
        build_input_inventory,
        inputs_from_url,
    )

    candidate_urls: list[str] = []
    for value in (
        *tuple(getattr(surface, "urls", ()) or ()),
        *tuple(getattr(surface, "api_endpoints", ()) or ()),
        *tuple(getattr(surface, "upload_endpoints", ()) or ()),
    ):
        text = str(value or "").strip()
        if text and text not in candidate_urls:
            candidate_urls.append(text)
    collected = list(build_input_inventory(urls=candidate_urls))
    if not collected:
        for url in candidate_urls:
            collected.extend(inputs_from_url(url))
    seen: set[tuple[str, str, str, str]] = set()
    bounded: list[Any] = []
    for item in collected:
        if item.unit_key in seen:
            continue
        seen.add(item.unit_key)
        bounded.append(item)
        if len(bounded) >= MAX_RECORDED_INPUT_POINTS:
            break
    return tuple(bounded)


def _serialized_input_points(items: Iterable[Any]) -> list[dict[str, Any]]:
    """Payload form of an input-point inventory (one shape for every producer)."""

    return [
        {
            "endpoint": item.endpoint,
            "method": item.method,
            "location": item.location,
            "name": item.name,
            "declared_type": item.declared_type,
            "required": item.required,
            "is_token": item.is_token,
            "source_ref": item.source_ref,
        }
        for item in items
    ]


def _record_web_surface_probe_assessment(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    requested_asset_ids: tuple[str, ...],
    assessed_asset_ids: tuple[str, ...],
    probe_run: WebSurfaceProbeRunResult,
    agent_context: AgentContextResponse | None,
    actor: str,
    extra_payload: dict[str, Any] | None = None,
) -> tuple[WebAssessmentRecord, AgentEvent]:
    successful_command_count = sum(result.exit_code == 0 for result in probe_run.command_results)
    failed_command_count = len(probe_run.command_failures)
    outcome = (
        "planned"
        if probe_run.dry_run
        else "failed"
        if not assessed_asset_ids
        else "degraded"
        if failed_command_count
        else "succeeded"
    )
    payload = {
        "run_id": probe_run.run_id,
        "requested_asset_ids": list(requested_asset_ids),
        "assessed_asset_ids": list(assessed_asset_ids),
        "dry_run": probe_run.dry_run,
        "planned_command_count": len(probe_run.planned_commands),
        "command_result_count": len(probe_run.command_results),
        "tool_result_envelope_count": len(probe_run.tool_result_envelopes),
        "tool_result_envelopes": [
            envelope.model_dump(mode="json") for envelope in probe_run.tool_result_envelopes[:24]
        ],
        "command_failures": [failure.model_dump(mode="json") for failure in probe_run.command_failures],
        "repair_plan": probe_run.repair_plan.model_dump(mode="json") if probe_run.repair_plan else None,
        "worker_reports": [report.model_dump(mode="json") for report in probe_run.worker_reports],
        # Input points derived from what the probe actually fetched: the surface
        # model used to describe only *where pages are*, never *where a value can
        # be supplied*, which is why hypotheses had to be guessed from field
        # mappings and path names (design review 03 §4.2, ledger A6).
        "input_points": _serialized_input_points(_derive_probe_input_points(probe_run)),
        "agent_context_fingerprint": (
            agent_context.context_fingerprint
            if agent_context is not None
            else next(
                (
                    str(result.agent_context_fingerprint or "")
                    for result in probe_run.asset_results
                    if str(result.agent_context_fingerprint or "").strip()
                ),
                "",
            )
        ),
        "agent_context_role": (
            agent_context.agent_role
            if agent_context is not None
            else "endpoint_coverage_closure"
        ),
        "warnings": list(probe_run.warnings),
        "truncated": probe_run.truncated,
        "outcome": outcome,
        "successful_command_count": successful_command_count,
        "failed_command_count": failed_command_count,
        **(extra_payload or {}),
    }

    existing = store.get_web_assessment(engagement_id)
    if not probe_run.dry_run and not assessed_asset_ids:
        event = emit_control_plane_event(store,
            engagement_id,
            event_type="web_surface.probe_failed",
            actor=actor,
            run_id=probe_run.run_id,
            payload=payload,
        )
        # Persist the attempt even when no command succeeded.  The summary and
        # coverage view must be able to distinguish "evaluated, no live
        # response" from "never probed", while Stage 2 eligibility still
        # depends on assessed asset_ids (successful coverage).
        merged_attempted_ids = _dedupe_preserve_order(
            (*((existing.attempted_asset_ids if existing else ())), *requested_asset_ids)
        )
        base_assessment = store.record_web_assessment(
            engagement_id,
            web_surface=existing.web_surface if existing is not None else WebSurface(),
            asset_ids=existing.asset_ids if existing is not None else (),
            attempted_asset_ids=merged_attempted_ids,
            relations=(
                tuple(
                    _dedupe_asset_relations(
                        (
                            *_passive_discovery_relations_from_events(store.list_events(engagement_id)),
                            *(existing.relations if existing is not None else ()),
                        )
                    )
                )
            ),
            candidate_findings=existing.candidate_findings if existing is not None else (),
            evidence_refs=existing.evidence_refs if existing is not None else (),
            actor=actor,
            payload=payload,
        )
        if not probe_run.dry_run:
            try:
                store.update_asset_web_coverage(
                    engagement_id,
                    _derive_asset_web_coverage(
                        store.list_assets(engagement_id),
                        base_assessment,
                        probe_run=probe_run,
                    ),
                    actor_id=actor,
                )
            except Exception:  # noqa: BLE001 - coverage is best-effort metadata.
                pass
        return base_assessment, event

    successful_evidence_refs = _successful_web_surface_evidence_refs(probe_run)
    merged_asset_ids = _dedupe_preserve_order(
        (*((existing.asset_ids if existing else ())), *assessed_asset_ids)
    )
    merged_attempted_ids = _dedupe_preserve_order(
        (
            *((existing.attempted_asset_ids if existing else ())),
            *((existing.asset_ids if existing else ())),
            *requested_asset_ids,
        )
    )
    merged_surface = (
        _merge_agent_web_surfaces(existing.web_surface, probe_run.web_surface)
        if existing is not None
        else probe_run.web_surface
    )
    merged_relations = tuple(
        _merge_contract_rows(
            existing.relations if existing else (),
            probe_run.relations,
            key="relation_id",
        )
    )
    model_findings = _with_validation_plans(probe_run.candidate_findings, surface=probe_run.web_surface)
    deterministic_findings = _derive_candidate_findings_from_web_surface(probe_run.web_surface)
    # Merge by claim identity, not by the per-assessment ``finding_id``.
    merged_findings = _merge_candidate_findings(
        existing.candidate_findings if existing else (),
        (*model_findings, *deterministic_findings),
    )
    merged_evidence_refs = tuple(
        _merge_contract_rows(
            existing.evidence_refs if existing else (),
            successful_evidence_refs,
            key="evidence_id",
        )
    )
    assessment = store.record_web_assessment(
        engagement_id,
        web_surface=merged_surface,
        asset_ids=merged_asset_ids,
        attempted_asset_ids=merged_attempted_ids,
        relations=tuple(
            _dedupe_asset_relations(
                (
                    *_passive_discovery_relations_from_events(store.list_events(engagement_id)),
                    *merged_relations,
                )
            )
        ),
        candidate_findings=merged_findings,
        evidence_refs=merged_evidence_refs,
        actor=actor,
        payload=payload,
    )
    if not probe_run.dry_run:
        try:
            store.update_asset_web_coverage(
                engagement_id,
                _derive_asset_web_coverage(
                    store.list_assets(engagement_id),
                    assessment,
                    probe_run=probe_run,
                ),
                actor_id=actor,
            )
        except Exception:  # noqa: BLE001 - coverage is best-effort metadata.
            pass
    return assessment, store.list_events(engagement_id)[-1]


def session_binding_for_origin(
    engagement_id: str,
    origin: str,
    *,
    browser_session_store: Any,
) -> dict[str, Any]:
    """The recorded browser session that matches one origin, or why there is none.

    One resolver for both callers: the deterministic Web surface probe binds a
    session for a *batch* of assets, and an obligation experiment binds one for the
    single unit it is about to request.  Two lookups would be two answers to "is this
    origin authenticated", and a login-wall target is exactly where the two would
    disagree -- one crawling with cookies while the other reads the login page back
    as if it were the target's own behaviour.  Measured 2026-09-18: an experiment
    whose planned URL sat behind a login gate recorded the gate's own login page (1523
    bytes) with ``ok: true``, so "the class is absent" and "we never reached the unit"
    were indistinguishable in the reading.

    ``cookies``/``headers`` are ``(name, value)`` tuples so the result stays hashable.
    """

    origin = str(origin or "").strip()
    if not origin:
        return {
            "cookies": (),
            "headers": (),
            "session_id": "",
            "origin": "",
            "source": "",
            "verified_at": "",
            "reason": "no origin to bind a session to",
        }
    if browser_session_store is None:
        return {
            "cookies": (),
            "headers": (),
            "session_id": "",
            "origin": origin,
            "source": "",
            "verified_at": "",
            "reason": "browser session store is unavailable",
        }
    try:
        sessions = browser_session_store.list(engagement_id)
    except Exception as exc:  # noqa: BLE001 - session lookup must not fail the probe
        return {
            "cookies": (),
            "headers": (),
            "session_id": "",
            "origin": origin,
            "source": "",
            "verified_at": "",
            "reason": f"browser session lookup failed: {exc}",
        }
    for session in sessions:
        session_origin = endpoint_origin(str(getattr(session, "target", "") or ""))
        cookies = dict(getattr(session, "cookies", {}) or {})
        if session_origin and session_origin == origin and cookies:
            return {
                "cookies": tuple((str(name), str(value)) for name, value in cookies.items()),
                "headers": tuple(
                    (str(name), str(value))
                    for name, value in (getattr(session, "headers", {}) or {}).items()
                ),
                "session_id": str(getattr(session, "session_id", "") or ""),
                "origin": origin,
                # How the session came to exist is part of the reading: a replay of a
                # cookie jar and a completed form login are not the same evidence, and
                # a reader that only sees "a session exists" cannot tell them apart.
                "source": str(getattr(session, "source", "") or ""),
                "verified_at": str(getattr(session, "last_verified_at", "") or ""),
                "reason": "",
            }
    return {
        "cookies": (),
        "headers": (),
        "session_id": "",
        "origin": origin,
        "source": "",
        "verified_at": "",
        "reason": "no recorded browser session with cookies matches this target",
    }


def web_probe_session_binding(
    engagement_id: str,
    assets: Sequence[Asset],
    *,
    browser_session_store: Any,
) -> dict[str, Any]:
    """Resolve an authenticated session for a Web probe batch.

    A login-wall target only exposes its real endpoint set to an authenticated
    crawler, so the deterministic probe reuses the durable browser session the
    platform already recorded for this origin instead of crawling anonymously
    and reporting a shallow surface.  When no session matches, the reason is
    returned so the caller can record ``auth_session_unavailable`` rather than
    silently probing anonymously.

    ``cookies``/``headers`` are ``(name, value)`` tuples: the profile is a
    frozen model, so its inputs have to stay hashable.
    """

    url_origins = {
        endpoint_origin(str(getattr(asset, "value", "") or ""))
        for asset in assets
        if getattr(asset, "asset_type", "") in {AssetType.URL, AssetType.SERVICE}
        or "://" in str(getattr(asset, "value", "") or "")
    }
    url_origins.discard("")
    if not url_origins:
        return {
            "cookies": (),
            "headers": (),
            "session_id": "",
            "origin": "",
            "reason": "no URL asset in this probe batch",
        }
    unmatched = "no recorded browser session with cookies matches this target"
    reason = unmatched
    for origin in sorted(url_origins):
        binding = session_binding_for_origin(
            engagement_id, origin, browser_session_store=browser_session_store
        )
        if binding["session_id"]:
            return binding
        if binding["reason"] and binding["reason"] != unmatched:
            # A store that is missing or erroring is a different fact from "no
            # session matches", and the caller records it by name.
            reason = str(binding["reason"])
            break
    return {
        "cookies": (),
        "headers": (),
        "session_id": "",
        "origin": sorted(url_origins)[0],
        "reason": reason,
    }


def bind_operator_test_identities_for_web_probe(
    engagement_id: str,
    assets: Sequence[Asset],
    *,
    runtime: Any,
) -> tuple[dict[str, Any], ...]:
    """Establish sessions from operator-registered identities before a crawl.

    The deterministic Stage-1 surface probe historically only reused an already
    recorded browser session.  A login-walled target therefore stayed at the
    login page even when the operator had registered a valid test account for
    the engagement.  This bridge uses exactly those registered identities, with
    the same bounded form-login service and credential redaction as the Agent's
    ``web_login_form`` tool.

    It deliberately invents no credentials and does not fall back to a site
    name.  An identity with an empty target is considered only when the probe
    batch contains a single origin, so a global identity is never sprayed across
    an unrelated multi-target scope.
    """

    from .web_login import origin_of
    from .web_login_service import run_form_login

    identity_store = getattr(runtime, "active_test_identity_store", None)
    session_store = getattr(runtime, "active_browser_session_store", None)
    if identity_store is None or session_store is None:
        return ()
    try:
        identities = tuple(identity_store.list(engagement_id))
    except Exception:
        return ()
    if not identities:
        return ()
    origins = sorted(
        {
            origin_of(str(getattr(asset, "value", "") or ""))
            for asset in assets
            if str(getattr(asset, "asset_type", "") or "") in {
                AssetType.URL.value,
                AssetType.SERVICE.value,
                "url",
                "service",
            }
            or "://" in str(getattr(asset, "value", "") or "")
        }
        - {""}
    )
    if not origins:
        return ()
    results: list[dict[str, Any]] = []
    for origin in origins[:8]:
        matching = tuple(
            identity
            for identity in identities
            if str(getattr(identity, "kind", "") or "") == "login"
            and bool(str(getattr(identity, "username", "") or ""))
            and bool(str(getattr(identity, "secret", "") or ""))
            and (
                origin_of(str(getattr(identity, "target", "") or "")) == origin
                or (
                    not str(getattr(identity, "target", "") or "").strip()
                    and len(origins) == 1
                )
            )
        )
        if not matching:
            continue
        first_extra = (
            matching[0].extra
            if isinstance(getattr(matching[0], "extra", None), dict)
            else {}
        )
        login_target = str(getattr(matching[0], "target", "") or "").strip()
        if origin_of(login_target) != origin:
            login_target = origin
        try:
            result = run_form_login(
                store=runtime.active_store,
                engagement_id=engagement_id,
                target=login_target,
                credentials=tuple(
                    {
                        "username": str(getattr(identity, "username", "") or ""),
                        "password": str(getattr(identity, "secret", "") or ""),
                        "why": (
                            f"operator-registered test identity "
                            f"{str(getattr(identity, 'label', '') or getattr(identity, 'identity_id', ''))}"
                        ),
                    }
                    for identity in matching
                ),
                actor_id="web_surface_auth_bootstrap",
                reason="use the operator's registered test identity for the approved Web target",
                session_store=session_store,
                username_field=str(first_extra.get("username_field") or "username"),
                password_field=str(first_extra.get("password_field") or "password"),
                extra_fields=(
                    first_extra.get("extra_fields")
                    if isinstance(first_extra.get("extra_fields"), Mapping)
                    else None
                ),
            )
        except Exception as exc:  # noqa: BLE001 - auth failure is a probe observation.
            result = {
                "origin": origin,
                "outcome": "error",
                "reason": f"{type(exc).__name__}: {str(exc)[:300]}",
                "attempts_used": 0,
                "session_id": "",
            }
        results.append(dict(result))
        if result.get("session_id"):
            break
    return tuple(results)


__all__ = ['MAX_RECORDED_INPUT_POINTS', '_asm_candidate_finding_id', '_asset_attention_score', '_asset_graph_sync_payload', '_build_stage1_correlations', '_build_stage1_recommendations', '_candidate_claim_identity', '_dedupe_asset_relations', '_derive_asset_web_coverage', '_derive_candidate_findings_from_web_surface', '_derive_probe_input_points', '_enrich_finding_channel', '_first_url_in_argv', '_input_points_from_web_surface', '_merge_agent_web_surfaces', '_merge_candidate_findings', '_merge_contract_rows', '_passive_discovery_relations_from_events', '_record_web_surface_probe_assessment', '_serialized_input_points', '_successful_web_surface_evidence_refs', '_validation_plan_for_finding', '_with_validation_plans', 'bind_operator_test_identities_for_web_probe', 'session_binding_for_origin', 'web_probe_session_binding']
