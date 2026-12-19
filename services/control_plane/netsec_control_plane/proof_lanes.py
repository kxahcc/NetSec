"""Capability-directed proof contracts for Host validation.

The vulnerability class is an identity label, not an execution recipe.  A
class alone cannot tell the platform which mechanism is present on a target,
which observable effect would distinguish a real flaw from normal behaviour,
or which instrument is available in the current deployment.  Those facts are
declared by the model on the hypothesis/work order and checked by the Judge.

This module therefore keeps only generic workflow invariants.  It never maps a
class to a tool, command, payload, target path, or mandatory proof depth.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from .class_vocabulary import class_alias, normalize_class_token


GENERIC_EVIDENCE_SHAPES: tuple[str, ...] = (
    "other:target-specific-effect",
)

GENERIC_PROOF_STEPS: tuple[str, ...] = (
    "establish_declared_preconditions",
    "run_bounded_capability_directed_experiment",
    "bind_target_effect_to_exact_input",
)

_KNOWN_LANE_IDS: dict[str, str] = {
    "sqli": "web.sqli",
    "xss": "web.xss",
    "command_injection": "web.command_injection",
    "path_traversal": "web.path_traversal",
    "file_upload": "web.file_upload",
    "auth": "web.auth",
    "default_credentials": "web.auth",
    "brute_force": "web.auth",
    "access_control": "web.access_control",
    "idor": "web.access_control",
    "bola": "web.access_control",
    "bopla": "web.access_control",
    "csrf": "web.csrf",
    "ssrf": "web.ssrf",
    "open_redirect": "web.open_redirect",
    "ssti": "web.ssti",
    "xxe": "web.xxe",
    "info_disclosure": "web.info_exposure",
    "security_misconfiguration": "web.info_exposure",
    "exposed_config": "web.info_exposure",
    "autoindex": "web.info_exposure",
    "secret_leak": "web.info_exposure",
    "known_cve": "host.known_cve",
    "subdomain_takeover": "host.subdomain_takeover",
}

_PROOF_DEPTH_TOKENS = frozenset(
    {
        "poc_strategy",
        "command_primitive",
        "exploit_primitive",
        "l4_control",
        "control",
        "l5_impact",
        "impact",
    }
)

PROOF_DEPTH_REQUIREMENTS: tuple[str, ...] = (
    "poc_strategy",
    "exploit_primitive",
    "control",
    "impact",
)

_DEPTH_FLAGS: dict[str, str] = {
    "poc_strategy": "requires_poc_strategy",
    "command_primitive": "requires_command_primitive",
    "exploit_primitive": "requires_command_primitive",
    "l4_control": "requires_l4",
    "control": "requires_l4",
    "l5_impact": "requires_l5",
    "impact": "requires_l5",
}


@dataclass(frozen=True)
class ProofLane:
    lane_id: str
    classes: tuple[str, ...]
    candidate_tools: tuple[str, ...]
    evidence_shapes: tuple[str, ...]
    proof_steps: tuple[str, ...]
    preconditions: tuple[str, ...] = ()
    capability_requirements: tuple[str, ...] = ()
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
            "capability_requirements": list(self.capability_requirements),
            "requires_poc_strategy": self.requires_poc_strategy,
            "requires_command_primitive": self.requires_command_primitive,
            "requires_l4": self.requires_l4,
            "requires_l5": self.requires_l5,
        }


def _strings(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        values = [value]
    elif isinstance(value, Mapping):
        values = list(value.values())
    elif isinstance(value, Iterable):
        values = list(value)
    else:
        values = [value]
    return [str(item).strip() for item in values if str(item).strip()]


def proof_lane_id_for_class(value: Any) -> str:
    key = normalize_class_token(class_alias(value))
    if not key:
        return "declared.validation"
    return _KNOWN_LANE_IDS.get(key, f"declared.{key}")


def proof_lane_for_class(value: Any) -> ProofLane:
    """Return the class identity and the generic no-recipe fallback contract."""

    key = normalize_class_token(class_alias(value))
    return ProofLane(
        lane_id=proof_lane_id_for_class(value),
        classes=(key,) if key else (),
        candidate_tools=(),
        evidence_shapes=GENERIC_EVIDENCE_SHAPES,
        proof_steps=GENERIC_PROOF_STEPS,
    )


def proof_preconditions_for_channel(channel: Mapping[str, Any]) -> tuple[str, ...]:
    """Generic state a proof needs before interpreting any observed effect."""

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
    if (
        channel_type in {"form", "html_form"}
        and method in {"POST", "PUT", "PATCH", "DELETE"}
    ):
        values.append("current_csrf_token_if_stateful_form")
    if bool(channel.get("state_changing")) or channel_type in {"upload", "state_change"}:
        values.append("state_change_rollback_plan")
    if bool(channel.get("requires_browser")) or channel_type in {"dom", "javascript", "spa"}:
        values.append("browser_execution_environment")
    for item in _strings(channel.get("preconditions")):
        values.append(item)
    return tuple(dict.fromkeys(values))


def _depth_tokens(channel: Mapping[str, Any]) -> set[str]:
    tokens = {
        normalize_class_token(item.replace("-", "_"))
        for item in _strings(
            channel.get("required_proof_depth")
            or channel.get("proof_depth_requirements")
        )
    }
    for source, token in (
        ("requires_poc_strategy", "poc_strategy"),
        ("requires_command_primitive", "command_primitive"),
        ("requires_l4", "l4_control"),
        ("requires_l5", "l5_impact"),
    ):
        if channel.get(source) is True:
            tokens.add(token)
    return {token for token in tokens if token in _PROOF_DEPTH_TOKENS}


def proof_contract_for_channel(channel: Mapping[str, Any]) -> ProofLane:
    """Build one channel's proof contract from declarations, never its class."""

    category = str(channel.get("category") or "").strip()
    evidence_shapes = tuple(
        dict.fromkeys(
            _strings(
                channel.get("declared_evidence_shapes")
                or channel.get("evidence_shapes")
                or channel.get("required_evidence_shapes")
            )
            or GENERIC_EVIDENCE_SHAPES
        )
    )
    proof_steps = tuple(
        dict.fromkeys(
            _strings(
                channel.get("proof_steps")
                or channel.get("validation_steps")
            )
            or GENERIC_PROOF_STEPS
        )
    )
    capability_requirements = tuple(
        dict.fromkeys(
            _strings(
                channel.get("capability_requirements")
                or channel.get("required_capabilities")
            )
        )
    )
    depth = _depth_tokens(channel)
    flags = {
        flag: any(_DEPTH_FLAGS.get(token) == flag for token in depth)
        for flag in {
            "requires_poc_strategy",
            "requires_command_primitive",
            "requires_l4",
            "requires_l5",
        }
    }
    return ProofLane(
        lane_id=proof_lane_id_for_class(category),
        classes=(normalize_class_token(class_alias(category)),)
        if category
        else (),
        candidate_tools=tuple(_strings(channel.get("candidate_tools"))),
        evidence_shapes=evidence_shapes,
        proof_steps=proof_steps,
        preconditions=proof_preconditions_for_channel(channel),
        capability_requirements=capability_requirements,
        **flags,
    )


def proof_lane_plan(
    channels: Iterable[Mapping[str, Any]],
    *,
    channel_limit: int = 32,
) -> tuple[dict[str, Any], ...]:
    """Group channels by identity while retaining declared proof facts."""

    rows: dict[str, dict[str, Any]] = {}
    for channel in list(channels)[:channel_limit]:
        if not isinstance(channel, Mapping):
            continue
        lane = proof_contract_for_channel(channel)
        row = rows.setdefault(
            lane.lane_id,
            {
                "lane_id": lane.lane_id,
                "classes": [],
                "channel_ids": [],
                "candidate_tools": [],
                "evidence_shapes": [],
                "preconditions": [],
                "proof_steps": [],
                "capability_requirements": [],
                "requires_poc_strategy": False,
                "requires_command_primitive": False,
                "requires_l4": False,
                "requires_l5": False,
            },
        )
        for class_name in lane.classes:
            if class_name and class_name not in row["classes"]:
                row["classes"].append(class_name)
        channel_id = str(channel.get("channel_id") or channel.get("finding_id") or "").strip()
        if channel_id and channel_id not in row["channel_ids"]:
            row["channel_ids"].append(channel_id)
        for key in (
            "candidate_tools",
            "evidence_shapes",
            "preconditions",
            "proof_steps",
            "capability_requirements",
        ):
            for value in getattr(lane, key):
                if value and value not in row[key]:
                    row[key].append(value)
        for flag in (
            "requires_poc_strategy",
            "requires_command_primitive",
            "requires_l4",
            "requires_l5",
        ):
            row[flag] = bool(row[flag] or getattr(lane, flag))
    return tuple(rows.values())


def proof_lane_requirements(channels: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Project the maximum declared proof depth without class-based inference."""

    contracts = [
        proof_contract_for_channel(channel)
        for channel in channels
        if isinstance(channel, Mapping)
    ]
    return {
        "active_proof_lane_ids": sorted({lane.lane_id for lane in contracts}),
        "requires_poc_strategy": any(lane.requires_poc_strategy for lane in contracts),
        "requires_command_primitive": any(
            lane.requires_command_primitive for lane in contracts
        ),
        "requires_l4": any(lane.requires_l4 for lane in contracts),
        "requires_l5": any(lane.requires_l5 for lane in contracts),
    }


_PROOF_DEPTH_FLAGS: dict[str, str] = {
    "poc_strategy": "requires_poc_strategy",
    "command_primitive": "requires_command_primitive",
    "exploit_primitive": "requires_command_primitive",
    "l4_control": "requires_l4",
    "l5_impact": "requires_l5",
}


def proof_lane_stage_plan(
    channels: Iterable[Mapping[str, Any]],
    *,
    stage: str,
    limit: int = 8,
) -> tuple[dict[str, Any], ...]:
    """Return only channels that declared the requested proof stage."""

    flag = _PROOF_DEPTH_FLAGS.get(str(stage or "").strip())
    if flag is None:
        raise ValueError(f"unknown proof stage {stage!r}")
    selected = [
        channel
        for channel in channels
        if isinstance(channel, Mapping)
        and bool(getattr(proof_contract_for_channel(channel), flag))
    ]
    return proof_lane_plan(selected, channel_limit=max(limit * 4, 32))[:limit]


def with_generic_proof_identity(channel: Mapping[str, Any]) -> dict[str, Any]:
    """Return a copy carrying the stable lane id and generic fallback fields."""

    lane = proof_contract_for_channel(channel)
    return {
        **dict(channel),
        "proof_lane_id": lane.lane_id,
        "required_evidence_shapes": list(lane.evidence_shapes),
        "proof_steps": list(lane.proof_steps),
        "capability_requirements": list(lane.capability_requirements),
        "requires_poc_strategy": lane.requires_poc_strategy,
        "requires_command_primitive": lane.requires_command_primitive,
        "requires_l4": lane.requires_l4,
        "requires_l5": lane.requires_l5,
    }
