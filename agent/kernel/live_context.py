"""Live-target policy resolution and effect evaluation."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from netsec_runtime_v3_contracts import (
    CapabilityDescriptor,
    EffectClass,
    LiveContextPolicy,
    LiveMutationMode,
    LivePolicyStatus,
    LiveRawExecutionMode,
    ModelVisibleLiveContext,
    TargetContext,
    TaskSpec,
)

from agent.verification.evidence_redaction import redact_evidence_text
from agent.runtime.scope import ResourceScopeEnvelope, ScopeEnvelope


_RISK_SCORES = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True)
class LiveContextDecision:
    allowed: bool
    reason: str
    applied: bool = False
    policy: LiveContextPolicy | None = None
    effect_class: EffectClass = EffectClass.READ_ONLY
    destructive_score: int = 0
    http_method: str = ""
    requires_approval: bool = False
    operator_required: bool = False
    platform_approved: bool = False
    force_cleanup: bool = False
    approval_ttl_seconds: int = 900
    approval_scope_hash: str = ""

    def audit_payload(self) -> dict[str, Any]:
        policy = self.policy
        return {
            "applied": self.applied,
            "policy_status": policy.status.value if policy is not None else "",
            "mutation_mode": policy.mutation_mode.value if policy is not None else "",
            "raw_execution_mode": (
                policy.raw_execution_mode.value if policy is not None else ""
            ),
            "allowed": self.allowed,
            "reason": self.reason[:400],
            "effect_class": self.effect_class.value,
            "destructive_score": self.destructive_score,
            "http_method": self.http_method,
            "requires_approval": self.requires_approval,
            "operator_required": self.operator_required,
            "platform_approved": self.platform_approved,
            "force_cleanup": self.force_cleanup,
            "approval_ttl_seconds": self.approval_ttl_seconds,
        }


def _utc(value: datetime | None = None) -> datetime:
    current = value or datetime.now(timezone.utc)
    if current.tzinfo is None:
        return current.replace(tzinfo=timezone.utc)
    return current.astimezone(timezone.utc)


def task_target_context(task: TaskSpec) -> str:
    profile = task.agent_profile
    if profile is not None and profile.target_context is not None:
        return profile.target_context.value
    return str(task.metadata.get("target_context") or "").strip().casefold()


def is_live_task(task: TaskSpec) -> bool:
    return task_target_context(task) == TargetContext.LIVE.value


def task_live_context_policy(task: TaskSpec) -> LiveContextPolicy | None:
    if not is_live_task(task):
        return None
    if task.live_context_policy is not None:
        return task.live_context_policy
    return LiveContextPolicy.conservative_default(
        engagement_id=str(task.metadata.get("engagement_id") or "")
    )


def resolve_task_live_context_policy(
    task: TaskSpec,
    *,
    requested: LiveContextPolicy | None = None,
) -> LiveContextPolicy | None:
    """Freeze one policy for a live Run or reject a mismatched/non-live request."""

    live = is_live_task(task)
    if not live:
        if requested is not None or task.live_context_policy is not None:
            raise ValueError("live_context_policy requires target_context=live")
        return None
    if (
        task.live_context_policy is not None
        and requested is not None
        and task.live_context_policy != requested
    ):
        raise ValueError(
            "request live_context_policy does not match the adapter policy"
        )
    policy = (
        requested
        or task.live_context_policy
        or LiveContextPolicy.conservative_default(
            engagement_id=str(task.metadata.get("engagement_id") or "")
        )
    )
    if policy.status is not LivePolicyStatus.ACTIVE:
        raise ValueError(
            f"live_context_policy is not active: {policy.status.value}"
        )
    return policy


def live_policy_digest(policy: LiveContextPolicy | None) -> str:
    if policy is None:
        return ""
    canonical = json.dumps(
        policy.model_dump(mode="json"),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def live_policy_matches_stored(
    task: TaskSpec,
    requested: LiveContextPolicy | None,
) -> bool:
    if not is_live_task(task):
        return requested is None and task.live_context_policy is None
    if requested is None:
        return True
    stored = task.live_context_policy
    default = LiveContextPolicy.conservative_default(
        engagement_id=str(task.metadata.get("engagement_id") or "")
    )
    if stored is None:
        return requested == default
    return requested == stored


def live_approval_scope_hash(base_scope_hash: str, policy: LiveContextPolicy | None) -> str:
    digest = live_policy_digest(policy)
    if not digest:
        return base_scope_hash
    return hashlib.sha256(f"{base_scope_hash}|{digest}".encode("utf-8")).hexdigest()


def model_visible_live_context(task: TaskSpec) -> ModelVisibleLiveContext | None:
    policy = task_live_context_policy(task)
    if policy is None:
        return None
    return ModelVisibleLiveContext(
        policy_status=policy.status.value,
        scope_targets=tuple(
            redact_evidence_text(item, 240) for item in policy.scope_targets[:32]
        ),
        denied_patterns=tuple(
            redact_evidence_text(item, 240) for item in policy.denied_patterns[:32]
        ),
        allowed_http_methods=policy.allowed_http_methods,
        mutation_mode=policy.mutation_mode.value,
        raw_execution_mode=policy.raw_execution_mode.value,
        destructive_max_score=policy.destructive_max_score,
        allow_authenticated=policy.allow_authenticated,
        time_window_start=policy.time_window_start,
        time_window_end=policy.time_window_end,
        approval_ttl_seconds=policy.approval_ttl_seconds,
        notes=redact_evidence_text(policy.notes, 600),
    )


def _schema_has_property(capability: CapabilityDescriptor, name: str) -> bool:
    schema = capability.input_schema
    if not isinstance(schema, Mapping):
        return False
    properties = schema.get("properties")
    if isinstance(properties, Mapping):
        return name in properties
    return name in schema


def declared_http_method(
    capability: CapabilityDescriptor,
    arguments: Mapping[str, Any],
) -> str:
    def normalized(value: Any) -> str:
        candidate = str(value or "").strip().upper()
        if not candidate:
            return ""
        return candidate if len(candidate) <= 64 else candidate[:64] + "..."

    effect_policy = capability.metadata.get("effect_policy")
    argument_name = ""
    default_argument = "GET"
    if isinstance(effect_policy, Mapping):
        argument_name = str(effect_policy.get("argument") or "").strip()
        default_argument = str(effect_policy.get("default_argument") or "GET").upper()
        if argument_name == "method":
            raw = arguments.get("method") if "method" in arguments else default_argument
            return normalized(raw or default_argument)
    if _schema_has_property(capability, "method"):
        raw = arguments.get("method") if "method" in arguments else "GET"
        return normalized(raw or "GET")
    return ""


def destructive_score(
    capability: CapabilityDescriptor,
    effect_class: EffectClass,
) -> int:
    raw = capability.metadata.get("destructive_score")
    if isinstance(raw, int) and not isinstance(raw, bool):
        return max(0, min(4, raw))
    if effect_class is EffectClass.READ_ONLY:
        return 0
    return _RISK_SCORES.get(capability.risk, 2)


def requires_authenticated(
    capability: CapabilityDescriptor,
    arguments: Mapping[str, Any],
) -> bool:
    if capability.metadata.get("requires_authentication") is True:
        return True
    requirements = capability.metadata.get("live_requirements")
    if isinstance(requirements, Mapping) and requirements.get("authenticated") is True:
        return True
    for key in ("credentials", "credential", "cookies", "cookie", "password"):
        value = arguments.get(key)
        if value not in (None, "", (), [], {}):
            return True
    headers = arguments.get("headers")
    if isinstance(headers, Mapping):
        for key, value in headers.items():
            if (
                str(key).strip().casefold()
                in {"authorization", "proxy-authorization", "cookie"}
                and value not in (None, "")
            ):
                return True
    return False


def _denied(
    *,
    policy: LiveContextPolicy,
    effect_class: EffectClass,
    reason: str,
    method: str = "",
    score: int = 0,
    ttl_seconds: int | None = None,
) -> LiveContextDecision:
    return LiveContextDecision(
        allowed=False,
        applied=True,
        policy=policy,
        reason=reason,
        effect_class=effect_class,
        destructive_score=score,
        http_method=method,
        approval_ttl_seconds=ttl_seconds or policy.approval_ttl_seconds,
    )


def _policy_scope_allows(scope_type: str, targets: tuple[str, ...], target: str) -> bool:
    if scope_type == "network":
        return ScopeEnvelope(targets).authorize(target).allowed
    if scope_type == "workspace":
        def normalized(value: str) -> str:
            return value.replace("\\", "/").rstrip("/")

        candidate = normalized(target)
        return any(
            candidate == normalized(item)
            or candidate.startswith(normalized(item) + "/")
            for item in targets
        )
    return ResourceScopeEnvelope(targets).authorize(target).allowed


def evaluate_live_context(
    *,
    task: TaskSpec,
    capability: CapabilityDescriptor,
    arguments: Mapping[str, Any],
    target: str,
    effect_class: EffectClass,
    scope_hash: str = "",
    now: datetime | None = None,
) -> LiveContextDecision:
    policy = task_live_context_policy(task)
    if policy is None:
        return LiveContextDecision(allowed=True, reason="")

    at = _utc(now)
    if policy.status is not LivePolicyStatus.ACTIVE:
        return _denied(
            policy=policy,
            effect_class=effect_class,
            reason=f"live policy is not active ({policy.status.value})",
        )
    if policy.time_window_start is not None and policy.time_window_end is not None:
        if at < _utc(policy.time_window_start) or at > _utc(policy.time_window_end):
            return _denied(
                policy=policy,
                effect_class=effect_class,
                reason="action is outside the live policy time window",
            )

    if target and capability.scope_type in {"network", "resource", "workspace"}:
        if policy.scope_targets:
            if not _policy_scope_allows(
                capability.scope_type,
                policy.scope_targets,
                target,
            ):
                return _denied(
                    policy=policy,
                    effect_class=effect_class,
                    reason="target is outside the live policy allow scope",
                )
        if policy.denied_patterns and any(
            re.search(pattern, target, flags=re.IGNORECASE)
            for pattern in policy.denied_patterns
        ):
            return _denied(
                policy=policy,
                effect_class=effect_class,
                reason="target matches a denied live policy pattern",
            )

    method = declared_http_method(capability, arguments)
    if method and method not in policy.allowed_http_methods:
        return _denied(
            policy=policy,
            effect_class=effect_class,
            reason=(
                f"HTTP method {method} is not allowed by the live policy "
                f"({','.join(policy.allowed_http_methods)})"
            ),
            method=method,
        )

    score = destructive_score(capability, effect_class)
    if score > policy.destructive_max_score:
        return _denied(
            policy=policy,
            effect_class=effect_class,
            reason=(
                f"action destructive score {score} exceeds live policy maximum "
                f"{policy.destructive_max_score}"
            ),
            method=method,
            score=score,
        )

    if requires_authenticated(capability, arguments) and not policy.allow_authenticated:
        return _denied(
            policy=policy,
            effect_class=effect_class,
            reason="authenticated testing is not allowed by the live policy",
            method=method,
            score=score,
        )

    raw_execution = capability.metadata.get("raw_execution") is True
    approval_needed = (
        effect_class is not EffectClass.READ_ONLY
        or capability.risk in {"high", "critical"}
        or raw_execution
    )
    operator_required = False
    platform_approved = False
    force_cleanup = False

    if raw_execution:
        if policy.raw_execution_mode is LiveRawExecutionMode.BLOCKED:
            return _denied(
                policy=policy,
                effect_class=effect_class,
                reason="raw execution is blocked by the live policy",
                method=method,
                score=score,
            )
        operator_required = (
            policy.raw_execution_mode is LiveRawExecutionMode.APPROVAL_REQUIRED
        )
        platform_approved = (
            policy.raw_execution_mode is LiveRawExecutionMode.AUTHORIZED
        )
        approval_needed = True
        force_cleanup = False
    else:
        if (
            effect_class is not EffectClass.READ_ONLY
            and policy.mutation_mode is LiveMutationMode.READ_ONLY
        ):
            return _denied(
                policy=policy,
                effect_class=effect_class,
                reason="live policy is read-only for target mutations",
                method=method,
                score=score,
            )
        if (
            effect_class is EffectClass.MUTATING
            and not capability.supports_cleanup
        ):
            return _denied(
                policy=policy,
                effect_class=effect_class,
                reason=(
                    "live target mutation requires a cleanup-capable capability "
                    "with baseline and readback verification"
                ),
                method=method,
                score=score,
            )
        if approval_needed:
            operator_required = (
                policy.mutation_mode
                in {LiveMutationMode.APPROVAL_REQUIRED, LiveMutationMode.READ_ONLY}
            )
            platform_approved = policy.mutation_mode is LiveMutationMode.AUTHORIZED
        force_cleanup = effect_class is EffectClass.MUTATING

    approval_scope_hash = live_approval_scope_hash(scope_hash, policy)
    return LiveContextDecision(
        allowed=True,
        reason="",
        applied=True,
        policy=policy,
        effect_class=effect_class,
        destructive_score=score,
        http_method=method,
        requires_approval=approval_needed,
        operator_required=operator_required,
        platform_approved=platform_approved,
        force_cleanup=force_cleanup,
        approval_ttl_seconds=policy.approval_ttl_seconds,
        approval_scope_hash=approval_scope_hash,
    )
