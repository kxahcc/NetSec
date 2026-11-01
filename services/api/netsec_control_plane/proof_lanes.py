"""Class-scoped proof-lane contracts for Host validation.

The class vocabulary says *what* must be proven.  This module says *how* a
proof for that class is shaped, in the evidence vocabulary the judge already
accepts.  It deliberately contains no target knowledge and no fixed command:
the model chooses the instrument and the request, while the platform keeps the
class's evidence standard stable across tools and turns.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from .class_vocabulary import class_alias, normalize_class_token


@dataclass(frozen=True)
class ProofLane:
    lane_id: str
    classes: tuple[str, ...]
    candidate_tools: tuple[str, ...]
    evidence_shapes: tuple[str, ...]
    proof_steps: tuple[str, ...]
    preconditions: tuple[str, ...] = ()
    requires_poc_strategy: bool = False
    requires_command_primitive: bool = False
    requires_l4: bool = False
    requires_l5: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "lane_id": self.lane_id,
            "classes": list(self.classes),
            "candidate_tools": list(self.candidate_tools),
            "evidence_shapes": list(self.evidence_shapes),
            "proof_steps": list(self.proof_steps),
            "preconditions": list(self.preconditions),
            "requires_poc_strategy": self.requires_poc_strategy,
            "requires_command_primitive": self.requires_command_primitive,
            "requires_l4": self.requires_l4,
            "requires_l5": self.requires_l5,
        }


_LANES: tuple[ProofLane, ...] = (
    ProofLane(
        lane_id="web.sqli",
        classes=("sqli",),
        candidate_tools=(
            "sqlmap_safe_probe",
            "curl_http_probe",
            "http_intruder",
            "http_replay_workflow",
            "web_login_form",
        ),
        evidence_shapes=("differential", "readback", "timing"),
        proof_steps=(
            "establish_authenticated_session_if_required",
            "capture_csrf_token_if_required",
            "establish_baseline",
            "send_bounded_probe",
            "bind_response_delta",
            "readback_effect",
        ),
        requires_poc_strategy=True,
    ),
    ProofLane(
        lane_id="web.xss",
        classes=("xss",),
        candidate_tools=("dalfox_xss_scan", "browser_verify", "curl_http_probe"),
        evidence_shapes=("browser_execution", "differential", "response_bound"),
        proof_steps=(
            "establish_baseline",
            "submit_marker_payload",
            "verify_execution_or_reflection",
        ),
    ),
    ProofLane(
        lane_id="web.command_injection",
        classes=("command_injection",),
        candidate_tools=("curl_http_probe", "kali_bash_exec"),
        evidence_shapes=("callback", "readback", "differential"),
        proof_steps=(
            "establish_baseline",
            "submit_marker_command",
            "readback_or_callback",
            "bind_command_effect",
        ),
        requires_poc_strategy=True,
        requires_command_primitive=True,
        requires_l4=True,
        requires_l5=True,
    ),
    ProofLane(
        lane_id="web.path_traversal",
        classes=("path_traversal",),
        candidate_tools=("curl_http_probe",),
        evidence_shapes=("readback", "differential"),
        proof_steps=(
            "establish_baseline",
            "request_known_file_or_traversal",
            "readback_content",
        ),
    ),
    ProofLane(
        lane_id="web.file_upload",
        classes=("file_upload",),
        candidate_tools=("curl_http_probe", "browser_verify"),
        evidence_shapes=("readback", "browser_execution", "response_bound"),
        proof_steps=(
            "upload_bounded_marker",
            "access_uploaded_artifact",
            "prove_content_or_execution",
        ),
        requires_poc_strategy=True,
    ),
    ProofLane(
        lane_id="web.auth",
        classes=("auth", "default_credentials", "brute_force"),
        candidate_tools=(
            "web_login_form",
            "hydra_configured_credential_check",
            "hydra_wordlist_brute",
        ),
        evidence_shapes=("credential_accepted", "unauthenticated_reachable"),
        proof_steps=(
            "submit_bounded_credentials",
            "record_session",
            "verify_authenticated_surface",
        ),
    ),
    ProofLane(
        lane_id="web.access_control",
        classes=("access_control", "idor", "bola", "bopla"),
        candidate_tools=("curl_http_probe", "browser_verify"),
        evidence_shapes=("cross_identity", "unauthenticated_reachable", "response_bound"),
        proof_steps=(
            "establish_identity_a",
            "establish_identity_b_or_anonymous",
            "compare_object_access",
        ),
    ),
    ProofLane(
        lane_id="web.csrf",
        classes=("csrf",),
        candidate_tools=(
            "http_state_change_workflow",
            "curl_http_probe",
            "browser_verify",
        ),
        evidence_shapes=("state_change_readback", "response_bound"),
        proof_steps=(
            "capture_authorized_state",
            "perform_bounded_state_change",
            "readback_change_and_rollback",
        ),
    ),
    ProofLane(
        lane_id="web.ssrf",
        classes=("ssrf",),
        candidate_tools=("curl_http_probe", "interaction_start"),
        evidence_shapes=("callback", "response_bound", "differential"),
        proof_steps=(
            "submit_callback_target",
            "observe_target_side_fetch",
            "bind_callback_to_request",
        ),
    ),
    ProofLane(
        lane_id="web.open_redirect",
        classes=("open_redirect",),
        candidate_tools=("curl_http_probe", "browser_verify"),
        evidence_shapes=("response_bound",),
        proof_steps=(
            "submit_offsite_target",
            "read_redirect_location",
        ),
    ),
    ProofLane(
        lane_id="web.ssti",
        classes=("ssti",),
        candidate_tools=("curl_http_probe", "kali_bash_exec"),
        evidence_shapes=("readback", "differential"),
        proof_steps=(
            "submit_templated_expression",
            "readback_evaluated_result",
        ),
    ),
    ProofLane(
        lane_id="web.xxe",
        classes=("xxe",),
        candidate_tools=("curl_http_probe", "interaction_start"),
        evidence_shapes=("readback", "callback"),
        proof_steps=(
            "submit_external_entity",
            "readback_or_callback",
        ),
    ),
    ProofLane(
        lane_id="web.info_exposure",
        classes=(
            "info_disclosure",
            "security_misconfiguration",
            "exposed_config",
            "autoindex",
            "secret_leak",
        ),
        candidate_tools=("curl_http_probe", "whatweb_fingerprint", "secret_scan_run"),
        evidence_shapes=("readback", "response_bound"),
        proof_steps=(
            "read_exposed_bytes",
            "explain_sensitivity",
        ),
    ),
    ProofLane(
        lane_id="host.known_cve",
        classes=("known_cve",),
        candidate_tools=("nuclei_safe_templates", "nuclei_fingerprint"),
        evidence_shapes=("version_association", "readback", "response_bound"),
        proof_steps=(
            "bind_observed_version",
            "match_safe_template_or_probe",
            "verify_target_response",
        ),
        requires_poc_strategy=True,
        requires_command_primitive=True,
    ),
    ProofLane(
        lane_id="host.subdomain_takeover",
        classes=("subdomain_takeover",),
        candidate_tools=("nuclei_safe_templates",),
        evidence_shapes=("version_association", "readback"),
        proof_steps=(
            "bind_dangling_dns_evidence",
            "verify_claimability",
        ),
    ),
)

_LANES_BY_CLASS: dict[str, ProofLane] = {
    class_name: lane
    for lane in _LANES
    for class_name in lane.classes
}

_GENERIC_LANE = ProofLane(
    lane_id="generic.validation",
    classes=(),
    candidate_tools=("curl_http_probe", "browser_verify", "nuclei_safe_templates"),
    evidence_shapes=("response_bound", "differential", "readback"),
    proof_steps=(
        "establish_baseline",
        "send_bounded_probe",
        "bind_target_effect",
    ),
)


def proof_lane_for_class(value: Any) -> ProofLane:
    key = normalize_class_token(class_alias(value))
    return _LANES_BY_CLASS.get(key, _GENERIC_LANE)


def proof_preconditions_for_channel(channel: Mapping[str, Any]) -> tuple[str, ...]:
    """Generic state a proof needs before it can interpret a probe.

    These are derived from channel facts, not from a per-vulnerability recipe.
    A novel class gets the same target/input/session/token/rollback discipline
    as a known class, while its evidence shape and mechanism remain the model's
    responsibility.
    """

    values: list[str] = ["target_binding", "reachability_baseline"]
    parameter = str(channel.get("param") or channel.get("parameter") or "").strip()
    location = str(channel.get("location") or "").strip()
    if parameter or location:
        values.append("exact_input_identity")
    if bool(channel.get("auth_required")) or str(
        channel.get("authentication") or ""
    ).lower() in {"required", "protected"}:
        values.append("authenticated_session_if_required")
    channel_type = str(channel.get("channel_type") or "").strip().lower()
    method = str(channel.get("method") or "").strip().upper()
    if channel_type in {"form", "html_form"} or (method == "POST" and parameter):
        values.append("current_csrf_token_if_stateful_form")
    if bool(channel.get("state_changing")) or channel_type in {
        "upload",
        "state_change",
        "form",
    }:
        values.append("state_change_rollback_plan")
    if bool(channel.get("requires_browser")) or channel_type in {"dom", "javascript", "spa"}:
        values.append("browser_execution_environment")
    return tuple(dict.fromkeys(values))


def proof_lane_plan(
    channels: Iterable[Mapping[str, Any]],
    *,
    channel_limit: int = 32,
) -> tuple[dict[str, Any], ...]:
    """Group channels by lane for one bounded L3 contract block."""

    rows: dict[str, dict[str, Any]] = {}
    for channel in list(channels)[:channel_limit]:
        if not isinstance(channel, Mapping):
            continue
        category = str(channel.get("category") or "").strip()
        lane = proof_lane_for_class(category)
        row = rows.setdefault(
            lane.lane_id,
            {
                "lane_id": lane.lane_id,
                "classes": [],
                "channel_ids": [],
                "evidence_shapes": list(lane.evidence_shapes),
                "preconditions": [],
                "proof_steps": list(lane.proof_steps),
            },
        )
        if category and category not in row["classes"]:
            row["classes"].append(category)
        channel_id = str(channel.get("channel_id") or channel.get("finding_id") or "").strip()
        if channel_id and channel_id not in row["channel_ids"]:
            row["channel_ids"].append(channel_id)
        for precondition in proof_preconditions_for_channel(channel):
            if precondition not in row["preconditions"]:
                row["preconditions"].append(precondition)
    return tuple(rows.values())


def proof_lane_requirements(channels: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Project the maximum proof depth required by the active channels' lanes."""

    lanes = {
        proof_lane_for_class(channel.get("category"))
        for channel in channels
        if isinstance(channel, Mapping)
    }
    return {
        "active_proof_lane_ids": sorted(lane.lane_id for lane in lanes),
        "requires_poc_strategy": any(lane.requires_poc_strategy for lane in lanes),
        "requires_command_primitive": any(lane.requires_command_primitive for lane in lanes),
        "requires_l4": any(lane.requires_l4 for lane in lanes),
        "requires_l5": any(lane.requires_l5 for lane in lanes),
    }


_PROOF_DEPTH_FLAGS: dict[str, str] = {
    "poc_strategy": "requires_poc_strategy",
    "command_primitive": "requires_command_primitive",
    "l4_control": "requires_l4",
    "l5_impact": "requires_l5",
}


def proof_lane_stage_plan(
    channels: Iterable[Mapping[str, Any]],
    *,
    stage: str,
    limit: int = 8,
) -> tuple[dict[str, Any], ...]:
    """Lane details for one proof stage, excluding lanes that stop earlier."""

    flag = _PROOF_DEPTH_FLAGS.get(str(stage or "").strip())
    if flag is None:
        raise ValueError(f"unknown proof stage {stage!r}")
    rows: list[dict[str, Any]] = []
    for row in proof_lane_plan(channels, channel_limit=max(limit * 4, 32)):
        lane = proof_lane_for_class(row["classes"][0] if row["classes"] else "")
        if not bool(getattr(lane, flag)):
            continue
        rows.append(
            {
                **row,
                "candidate_tools": list(lane.candidate_tools),
            }
        )
        if len(rows) >= limit:
            break
    return tuple(rows)
