"""Host subagent/action identity, lineage and target-binding contracts."""

from __future__ import annotations

import json
from typing import Any
from netsec_v2_contracts import (
    ActionRequest,
    ActionRequestStatus,
    Asset,
    ContractViolation,
    TargetBinding,
)
from .mission_identity import (
    graph_run_id_for,
    runtime_conversation_id,
    stage1_mission_id,
)


def _validate_subagent_result_contract(
    schema: dict[str, Any],
    *,
    result_summary: str,
    findings: tuple[str, ...],
    final_recommendations: tuple[str, ...],
    evidence_refs: tuple[str, ...] = (),
) -> list[str]:
    # 2.2: lightweight, explicit completion contract validated by the control
    # plane (mirrors structured-output contracts elsewhere in the product).
    errors: list[str] = []
    if schema.get("require_findings") and not findings:
        errors.append("findings is required by the profile completion contract")
    if schema.get("require_recommendations") and not final_recommendations:
        errors.append(
            "final_recommendations is required by the profile completion contract"
        )
    min_chars = int(schema.get("min_summary_chars") or 0)
    if min_chars and len(str(result_summary or "").strip()) < min_chars:
        errors.append(f"result_summary must be at least {min_chars} characters")
    prefix = str(schema.get("finding_prefix") or "")
    if prefix:
        missing = [item for item in findings if prefix not in str(item)]
        if missing:
            errors.append(
                f"every finding must include prefix {prefix!r}; {len(missing)} finding(s) lack it"
            )

    def normalized_ref(value: Any) -> str:
        text = str(value or "").strip()
        if text.startswith("ev_tool_subagent:"):
            return text[len("ev_tool_") :]
        return text

    actual_refs = {
        normalized_ref(ref) for ref in evidence_refs if str(ref or "").strip()
    }
    for finding in findings:
        text = str(finding or "").strip()
        if not text.startswith("evidence:"):
            continue
        try:
            row = json.loads(text[len("evidence:") :])
        except json.JSONDecodeError:
            continue
        if not isinstance(row, dict):
            continue
        verdict = str(row.get("verdict") or row.get("status") or "").strip().lower()
        if verdict not in {"confirmed", "accepted", "validated"}:
            continue
        row_refs = {
            normalized_ref(ref)
            for ref in (
                row.get("evidence_ref_ids")
                or row.get("evidence_refs")
                or row.get("evidence_ref")
                or row.get("evidence_id")
                or ()
            )
            if str(ref or "").strip()
        }
        if not row_refs:
            errors.append("confirmed subagent findings must cite evidence_ref_ids")
            continue
        if not row_refs.intersection(actual_refs):
            errors.append(
                "confirmed subagent findings must cite at least one actual child-namespace evidence ref"
            )
    return errors


def _stage1_action_lineage(
    engagement_id: str, *, projection: Any
) -> tuple[str, str, str]:
    stage1_id = stage1_mission_id(engagement_id)
    mission = next(
        (item for item in projection.missions if item.mission_id == stage1_id), None
    )
    conversation_id = (
        mission.primary_conversation_id
        if mission is not None and mission.primary_conversation_id
        else runtime_conversation_id(engagement_id, "supervisor")
    )
    graph_run_id = (
        mission.active_graph_run_id
        if mission is not None and mission.active_graph_run_id
        else graph_run_id_for(conversation_id)
    )
    return stage1_id, conversation_id, graph_run_id


def _find_reusable_action_request(
    requests: tuple[ActionRequest, ...],
    *,
    gate_type: str,
    asset_ids: tuple[str, ...],
    conversation_id: str,
) -> ActionRequest | None:
    requested = set(asset_ids)
    for action_request in requests:
        if action_request.gate_type != gate_type:
            continue
        if action_request.conversation_id != conversation_id:
            continue
        if action_request.status not in {
            ActionRequestStatus.PROPOSED,
            ActionRequestStatus.WAITING_USER,
            ActionRequestStatus.FAILED,
        }:
            continue
        allowed = set(
            _action_request_effective_asset_ids(
                action_request,
                {},
                default_key=(
                    "candidate_asset_ids"
                    if gate_type in {"asset_approval", "scope_amendment"}
                    else "eligible_asset_ids"
                ),
                fallback_key="approved_asset_ids",
            )
        )
        if requested and requested.issubset(allowed):
            return action_request
    return None


def _duplicate_host_action_request_ids(
    requests: tuple[ActionRequest, ...],
    *,
    action_request: ActionRequest,
    host_run_id: str,
) -> tuple[str, ...]:
    """Older pending Host gate requests made obsolete by this interrupt."""

    return tuple(
        item.action_request_id
        for item in requests
        if item.action_request_id != action_request.action_request_id
        and item.graph_run_id == action_request.graph_run_id
        and item.conversation_id == action_request.conversation_id
        and item.host_run_id == host_run_id
        and item.gate_type == action_request.gate_type
        and item.status
        in {
            ActionRequestStatus.PROPOSED,
            ActionRequestStatus.WAITING_USER,
            ActionRequestStatus.FAILED,
        }
    )


def _asset_target_binding(asset: Asset) -> TargetBinding:
    value = asset.value
    asset_type = asset.asset_type.value
    if asset_type == "url" or value.startswith(("http://", "https://")):
        return TargetBinding(asset_id=asset.asset_id, url=value)
    if asset_type in {"ip", "cidr"}:
        return TargetBinding(asset_id=asset.asset_id, ip=value)
    if asset_type == "service":
        host, service, port = _parse_service_asset_value(value)
        return TargetBinding(
            asset_id=asset.asset_id,
            ip=host if _looks_like_ip(host) else None,
            domain=None if _looks_like_ip(host) else host,
            service=service,
            port=port,
        )
    return TargetBinding(asset_id=asset.asset_id, domain=value)


def _parse_service_asset_value(value: str) -> tuple[str, str | None, int | None]:
    text = value.strip()
    service: str | None = None
    if "/" in text:
        text, service_part = text.split("/", 1)
        service = service_part.strip() or None
    host = text
    port: int | None = None
    if ":" in text:
        host_part, port_part = text.rsplit(":", 1)
        if port_part.isdigit():
            host = host_part
            port = int(port_part)
    return host.strip() or value, service, port


def _looks_like_ip(value: str) -> bool:
    parts = value.split(".")
    return len(parts) == 4 and all(
        part.isdigit() and 0 <= int(part) <= 255 for part in parts
    )


def _action_request_effective_asset_ids(
    action_request: ActionRequest,
    requested_payload: dict[str, Any],
    *,
    default_key: str,
    fallback_key: str = "",
) -> tuple[str, ...]:
    allowed = tuple(
        str(item)
        for item in action_request.resume_payload.get(default_key, ())
        if str(item)
    )
    if not allowed and fallback_key:
        allowed = tuple(
            str(item)
            for item in action_request.resume_payload.get(fallback_key, ())
            if str(item)
        )
    requested = tuple(
        str(item) for item in requested_payload.get("asset_ids", ()) if str(item)
    )
    if requested and not set(requested).issubset(set(allowed)):
        raise ContractViolation(
            f"Human Gate target expansion rejected; requested assets exceed interrupt snapshot for {action_request.gate_type}"
        )
    return tuple(dict.fromkeys(requested or allowed))
