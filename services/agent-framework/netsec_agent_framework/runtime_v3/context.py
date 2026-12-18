from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, replace
from typing import Any, Mapping, Sequence

from netsec_runtime_v3_contracts import (
    AgentProfileSpec,
    AgentRoleSummary,
    CapabilityDescriptor,
    CapabilityPreflightItem,
    ContextWorkboard,
    EvaluatorFeedback,
    ModelVisibleContext,
    ModelVisibleEvaluatorFeedback,
    Observation,
    SkillManifest,
    TaskSpec,
)

from .capabilities import capabilities_after_preflight
from .prompt_composer import PromptComposer


_SECRET_NAME = (
    r"(?<![A-Za-z0-9_.-])"
    r"[A-Za-z0-9_.-]*(?:api[_-]?key|access[_-]?key|private[_-]?key|"
    r"secret[_-]?key|authorization|cookie|password|passwd|secret|token|"
    r"credential|credentials)\b"
)
_SECRET_PATTERN = re.compile(
    rf"(?i)({_SECRET_NAME})(\s*[:=]\s*)([^\s,;]+)"
)
_SCHEME_SECRET_PATTERN = re.compile(
    rf"(?i)({_SECRET_NAME})(\s*[:=]\s*)(?:bearer|basic)\s+\S+"
)
_QUOTED_SECRET_PATTERN = re.compile(
    r"(?i)([\"'][A-Za-z0-9_.-]*(?:api[_-]?key|apikey|access[_-]?key|"
    r"private[_-]?key|secret[_-]?key|authorization|cookie|cookies|set-cookie|"
    r"password|passwd|secret|token|credential|credentials)[\"']"
    r"\s*:\s*)(?:[\"'](?:\\.|[^\"'])*[\"']|\[[^\]]*\]|\{[^}]*\}|[^,}\s]+)"
)
_SENSITIVE_KEYS = frozenset(
    {
        "access_key",
        "apikey",
        "api_key",
        "authorization",
        "cookie",
        "cookies",
        "credential",
        "credentials",
        "passwd",
        "password",
        "private_key",
        "secret",
        "secret_key",
        "set_cookie",
        "token",
    }
)


def _canonical_sha256(value: Mapping[str, Any]) -> str:
    encoded = json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _redact(text: str) -> str:
    stripped = str(text).strip()
    if stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(stripped)
        except (TypeError, ValueError):
            parsed = None
        else:
            return json.dumps(
                _redact_payload(parsed),
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
    scheme_redacted = _SCHEME_SECRET_PATTERN.sub(
        lambda match: f"{match.group(1)}{match.group(2)}[REDACTED]",
        text,
    )
    plain_redacted = _SECRET_PATTERN.sub(
        lambda match: f"{match.group(1)}{match.group(2)}[REDACTED]",
        scheme_redacted,
    )
    return _QUOTED_SECRET_PATTERN.sub(
        lambda match: f'{match.group(1)}"[REDACTED]"',
        plain_redacted,
    )


def _redact_payload(value: Any, *, key: str = "") -> Any:
    if key and _sensitive_key(key):
        return "[REDACTED]"
    if isinstance(value, Mapping):
        return {
            str(item_key): _redact_payload(item_value, key=str(item_key))
            for item_key, item_value in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_redact_payload(item) for item in value]
    if isinstance(value, str):
        return _redact(value)
    return value


def _sensitive_key(key: str) -> bool:
    normalized = re.sub(r"[^a-z0-9]+", "_", str(key).casefold()).strip("_")
    return normalized in _SENSITIVE_KEYS or normalized.endswith(
        (
            "_access_key",
            "_api_key",
            "_credential",
            "_credentials",
            "_passwd",
            "_password",
            "_private_key",
            "_secret",
            "_secret_key",
            "_token",
        )
    )


def _bounded_excerpt(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    head = max(1, limit * 2 // 3)
    tail = max(0, limit - head)
    return (
        text[:head]
        + "\n...[truncated; run a narrower query if more detail is required]...\n"
        + (text[-tail:] if tail else "")
    )


def _bounded_history_value(
    value: Any,
    *,
    string_limit: int = 400,
    item_limit: int = 20,
    depth: int = 0,
) -> Any:
    if depth > 5:
        return "<truncated>"
    if isinstance(value, Mapping):
        return {
            str(key): _bounded_history_value(
                item,
                string_limit=string_limit,
                item_limit=item_limit,
                depth=depth + 1,
            )
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [
            _bounded_history_value(
                item,
                string_limit=string_limit,
                item_limit=item_limit,
                depth=depth + 1,
            )
            for item in value[:item_limit]
        ]
    if isinstance(value, str):
        return value[:string_limit] + (
            "...[truncated]" if len(value) > string_limit else ""
        )
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value)[:string_limit]


def _model_visible_action_history(action: Mapping[str, Any]) -> dict[str, Any]:
    """Project one stored action into the exact model-facing action shape.

    Assistant history is a few-shot example. Sending harness wrappers or
    platform-owned fields teaches the model the wrong JSON shape and breaks the
    append-only prompt prefix. Keep only the model-visible fields for one kind
    and preserve a valid, bounded JSON value.
    """

    kind = str(action.get("kind") or "")
    payload: dict[str, Any] = {"kind": kind}
    if kind == "tool":
        tool = action.get("tool_id") or action.get("tool") or action.get("name")
        if tool:
            payload["tool"] = str(tool)
        arguments = action.get("arguments")
        payload["arguments"] = dict(arguments) if isinstance(arguments, Mapping) else {}
    elif kind == "observation":
        payload["observation"] = str(action.get("observation") or "")
    elif kind == "reflect":
        payload["reflection"] = str(action.get("reflection") or "")
    elif kind == "delegate":
        payload.update(
            {
                "role": str(action.get("role") or ""),
                "objective": str(action.get("objective") or ""),
                "context": str(action.get("context") or ""),
            }
        )
    elif kind == "submit_solution":
        payload["solution"] = str(action.get("solution") or "")
    elif kind == "finish":
        payload["message"] = str(
            action.get("finish_reason") or action.get("message") or ""
        )
    elif kind == "ask":
        payload["question"] = str(action.get("question") or "")

    bounded = _bounded_history_value(_redact_payload(payload))
    rendered = json.dumps(
        bounded,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    if len(rendered) <= 2000:
        return dict(bounded) if isinstance(bounded, Mapping) else payload
    if kind == "tool":
        arguments = payload.get("arguments")
        return {
            "kind": "tool",
            "tool": payload.get("tool", ""),
            "arguments": {
                "keys": sorted(str(key) for key in (arguments or {}))[:20],
                "truncated": True,
            },
        }
    for key, value in list(payload.items()):
        if isinstance(value, str) and len(value) > 500:
            payload[key] = value[:500] + "...[truncated]"
    return payload


def _observation_history_item(
    item: Observation,
    *,
    summary_chars: int,
    output_excerpt_chars: int,
) -> dict[str, Any]:
    artifact_ref = next(
        (
            evidence.artifact.artifact_id
            for evidence in item.evidence_refs
            if evidence.artifact is not None
        ),
        item.artifact_refs[0].artifact_id if item.artifact_refs else "",
    )
    result = {
        "entry_type": "observation",
        "step": item.step,
        "kind": item.kind,
        "status": item.status,
        "error_code": item.error_code.value if item.error_code else "",
        "summary": _redact(item.summary[:summary_chars]),
        "output_excerpt": _redact(
            _bounded_excerpt(
                str(item.payload.get("output_excerpt") or ""),
                output_excerpt_chars,
            )
        ),
        "target": _redact(item.target),
        "trust_level": "target" if item.trust_level == "capability" else item.trust_level,
        "has_evidence": bool(item.evidence_refs),
        "has_artifact": bool(item.artifact_refs),
    }
    if artifact_ref:
        result["artifact_ref"] = artifact_ref
    return result


@dataclass(frozen=True)
class RuntimeV3ContextBuilder:
    recent_observation_limit: int = 12
    evidence_pointer_limit: int = 24
    summary_chars: int = 800
    output_excerpt_chars: int = 600
    memory_record_limit: int = 8
    role_catalog: tuple[AgentRoleSummary, ...] = ()

    def with_role_catalog(
        self,
        catalog: Sequence[AgentRoleSummary],
    ) -> RuntimeV3ContextBuilder:
        return replace(self, role_catalog=tuple(catalog))

    def _available_roles(self, task: TaskSpec) -> tuple[AgentRoleSummary, ...]:
        profile = task.agent_profile
        if profile is None:
            return ()
        allowed = set(profile.delegation_policy.allowed_roles)
        if profile.delegation_policy.enabled and allowed:
            return tuple(
                item
                for item in self.role_catalog
                if item.role in allowed or item.role == profile.role
            )
        return tuple(
            item for item in self.role_catalog if item.role == profile.role
        )

    def stable_prefix(self, task: TaskSpec) -> dict[str, str]:
        outcome = _task_outcome_projection(task)
        profile = task.agent_profile
        active_skills = _active_skills(task)
        available_roles = self._available_roles(task)
        prefix = {
            "objective": task.objective,
            "task_type": task.task_type,
            "target": task.target,
            "adapter_id": task.adapter_id,
            "outcome_kind": outcome["outcome_kind"],
            "requires_official_submission": str(
                outcome["requires_official_submission"]
            ).lower(),
            "success_conditions": " | ".join(outcome["success_conditions"]),
            "completion_instruction": outcome["completion_instruction"],
            "agent_profile_id": profile.profile_id if profile else "",
            "agent_profile_version": profile.version if profile else "",
            "agent_profile_hash": profile.profile_hash if profile else "",
            "skill_manifests": json.dumps(
                {
                    f"{item.skill_id}@{item.version}": item.manifest_hash
                    for item in active_skills
                },
                sort_keys=True,
                separators=(",", ":"),
            ),
            "available_roles": json.dumps(
                [
                    item.model_dump(mode="json")
                    for item in available_roles
                ],
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ),
        }
        return {key: _redact(value) for key, value in prefix.items()}

    def build(
        self,
        *,
        run_id: str,
        step: int,
        task: TaskSpec,
        observations: Sequence[Observation],
        capabilities: Sequence[CapabilityDescriptor],
        capability_preflight: Sequence[CapabilityPreflightItem] = (),
        latest_evaluator_feedback: EvaluatorFeedback | None = None,
        pending_mutation_ids: Sequence[str] = (),
        memory_records: Sequence[dict[str, Any]] = (),
        transcript: Sequence[Mapping[str, Any]] = (),
    ) -> ModelVisibleContext:
        outcome = _task_outcome_projection(task)
        profile = task.agent_profile
        active_skills = _active_skills(task)
        dynamic_skills = _runtime_activated_skills(
            observations,
            baseline_rows=active_skills,
        )
        visible_capabilities = _profile_visible_capabilities(
            capabilities,
            profile,
        )
        stable_prefix_payload = self.stable_prefix(task)
        visible_capability_ids = {
            item.capability_id for item in visible_capabilities
        }
        visible_preflight = tuple(
            item
            for item in capability_preflight
            if item.capability_id in visible_capability_ids
        )
        active_capabilities = capabilities_after_preflight(
            visible_capabilities,
            visible_preflight,
        )
        recent_limit = (
            profile.context_policy.recent_observation_limit
            if profile is not None
            and profile.context_policy.recent_observation_limit is not None
            else self.recent_observation_limit
        )
        evidence_limit = (
            profile.context_policy.evidence_pointer_limit
            if profile is not None
            and profile.context_policy.evidence_pointer_limit is not None
            else self.evidence_pointer_limit
        )
        memory_limit = (
            profile.memory_policy.max_records
            if profile is not None
            else self.memory_record_limit
        )
        max_skill_chars = (
            profile.context_policy.max_skill_guidance_chars
            if profile is not None
            else 4000
        )
        reflection_limit = (
            profile.context_policy.reflection_limit
            if profile is not None
            else 4
        )
        prompt_bundle_hash = ""
        if profile is not None:
            prompt_bundle = PromptComposer().compose_for_profile(
                profile=profile,
                skills=active_skills,
                capabilities=visible_capabilities,
                adapter_id=task.adapter_id,
                run_contract=(
                    f"objective={task.objective}\n"
                    f"target={task.target}\n"
                    f"task_type={task.task_type}\n"
                    f"outcome_kind={outcome['outcome_kind']}"
                ),
            )
            prompt_bundle_hash = prompt_bundle.bundle_hash
        recent = tuple(observations[-recent_limit:])
        reflections = tuple(
            _redact(item.summary[: min(self.summary_chars, 200)])
            for item in observations
            if item.kind == "reflection" and item.summary
        )
        recent_reflections = reflections[-reflection_limit:]
        if transcript:
            history_items: list[dict[str, Any]] = []
            for raw in transcript:
                entry_type = str(raw.get("entry_type") or "observation")
                if entry_type == "action":
                    action = raw.get("action")
                    if not isinstance(action, Mapping):
                        continue
                    visible_action = _model_visible_action_history(action)
                    history_items.append(
                        {
                            "entry_type": "action",
                            "step": int(raw.get("turn") or 0),
                            "kind": str(visible_action.get("kind") or ""),
                            "content": json.dumps(
                                visible_action,
                                ensure_ascii=False,
                                sort_keys=True,
                                separators=(",", ":"),
                            ),
                        }
                    )
                    continue
                observation = raw.get("observation")
                if not isinstance(observation, Mapping):
                    continue
                try:
                    item = Observation.model_validate(observation)
                except ValueError:
                    continue
                history_items.append(
                    _observation_history_item(
                        item,
                        summary_chars=self.summary_chars,
                        output_excerpt_chars=self.output_excerpt_chars,
                    )
                )
            history = tuple(history_items)
        else:
            history = tuple(
                _observation_history_item(
                    item,
                    summary_chars=self.summary_chars,
                    output_excerpt_chars=self.output_excerpt_chars,
                )
                for item in observations
            )
        evidence_pointers: list[dict[str, str]] = []
        seen_evidence_ids: set[str] = set()
        for observation in reversed(tuple(observations)):
            for evidence in reversed(observation.evidence_refs):
                if evidence.evidence_id in seen_evidence_ids:
                    continue
                seen_evidence_ids.add(evidence.evidence_id)
                artifact = evidence.artifact
                evidence_pointers.append(
                    {
                        "kind": evidence.kind,
                        "target": _redact(evidence.target[:160]),
                        "summary": _redact(evidence.summary[:160]),
                        "artifact_available": artifact is not None,
                        "artifact_ref": (
                            artifact.artifact_id if artifact is not None else ""
                        ),
                    }
                )
                if len(evidence_pointers) >= evidence_limit:
                    break
            if len(evidence_pointers) >= evidence_limit:
                break
        latest_error = next(
            (
                _redact(item.summary[: self.summary_chars])
                for item in reversed(recent)
                if item.status in {"error", "blocked", "unknown"}
            ),
            "",
        )
        preflight_guidance = tuple(
            f"{item.capability_id}: {item.status}"
            + (f" ({item.reason})" if item.reason else "")
            for item in visible_preflight
            if item.status != "available"
        )
        capability_guidance = (
            (*preflight_guidance, "No capability provider is available for the active task.")
            if not active_capabilities
            else preflight_guidance
        )
        if pending_mutation_ids:
            capability_guidance = (
                *capability_guidance,
                (
                    "A previous action may have changed target state. Assess the "
                    "current state, perform an ordinary compensating action on the "
                    "same target to restore the target if needed, then perform a "
                    "fresh read-only readback to confirm the result."
                ),
            )
        evaluator_feedback = (
            ModelVisibleEvaluatorFeedback(
                status=latest_evaluator_feedback.status,
                message=_redact(latest_evaluator_feedback.message[: self.summary_chars]),
                submission_id=_redact(latest_evaluator_feedback.submission_id),
                score=latest_evaluator_feedback.score,
            )
            if latest_evaluator_feedback is not None
            else None
        )
        return ModelVisibleContext(
            run_id=run_id,
            step=step,
            objective=task.objective,
            target=task.target,
            task_type=task.task_type,
            outcome_kind=outcome["outcome_kind"],
            success_conditions=outcome["success_conditions"],
            requires_official_submission=outcome["requires_official_submission"],
            completion_instruction=outcome["completion_instruction"],
            agent_profile=profile,
            skills=tuple(
                _bounded_skill_manifest(item, max_skill_chars) for item in active_skills
            ),
            dynamic_skills=tuple(
                _bounded_skill_manifest(item, max_skill_chars)
                for item in dynamic_skills
            ),
            available_roles=self._available_roles(task),
            allowed_actions=task.allowed_actions,
            stable_prefix_sha256=_canonical_sha256(stable_prefix_payload),
            prompt_bundle_hash=prompt_bundle_hash,
            history=history,
            latest_observations=tuple(
                {
                    "kind": item.kind,
                    "status": item.status,
                    "error_code": item.error_code.value if item.error_code else "",
                    "summary": _redact(item.summary[: self.summary_chars]),
                    "output_excerpt": _redact(
                        _bounded_excerpt(
                            str(item.payload.get("output_excerpt") or ""),
                            self.output_excerpt_chars,
                        )
                    ),
                    "has_evidence": bool(item.evidence_refs),
                    "has_artifact": bool(item.artifact_refs),
                    "target": item.target,
                    "trust_level": (
                        "target"
                        if item.trust_level == "capability"
                        else item.trust_level
                    ),
                }
                for item in recent
            ),
            evidence_pointers=tuple(evidence_pointers),
            memory_records=tuple(
                {
                    "kind": _redact(str(item.get("kind") or "")),
                    "target": _redact(str(item.get("target") or "")),
                    "summary": _redact(
                        str(item.get("summary") or "")[:160]
                    ),
                    "created_at": str(item.get("created_at") or ""),
                }
                for item in memory_records[:memory_limit]
            ),
            available_capability_groups=tuple(
                sorted(
                    {domain for item in active_capabilities for domain in item.domains}
                )
            ),
            active_capabilities=tuple(
                item.capability_id for item in active_capabilities
            ),
            latest_evaluator_feedback=evaluator_feedback,
            workboard=ContextWorkboard(
                open_observation_count=len(recent),
                latest_error=latest_error,
                restoration_required=bool(pending_mutation_ids),
                evidence_pointer_count=len(evidence_pointers),
                memory_record_count=len(memory_records[:memory_limit]),
                capability_guidance=capability_guidance,
                pending_feedback=(
                    (evaluator_feedback.message,)
                    if evaluator_feedback
                    and evaluator_feedback.status == "pending"
                    else ()
                ),
                reflection_count=len(reflections),
                latest_reflection=(
                    reflections[-1] if reflections else ""
                ),
                recent_reflections=recent_reflections,
                capability_health=visible_preflight,
            ),
            guidance=capability_guidance,
        )


def _task_outcome_projection(task: TaskSpec) -> dict[str, Any]:
    contract = task.outcome_contract
    evaluator_required = bool(
        contract.evaluator_required
        if contract is not None
        else task.task_type in {"benchmark", "ctf"}
    )
    outcome_kind = (
        contract.kind.value
        if contract is not None
        else ("benchmark" if task.task_type == "benchmark" else "ctf")
        if task.task_type in {"benchmark", "ctf"}
        else "open_ended"
    )
    success_conditions = (
        tuple(contract.success_conditions) if contract is not None else ()
    )
    if evaluator_required:
        completion_instruction = (
            "This is an evaluated challenge. Work toward the official task goal "
            "described by the objective and provided materials. Obtain the requested "
            "flag, answer, solution, or proof required by that goal and submit it "
            "with submit_solution. Discovering vulnerabilities is an intermediate "
            "means, not task completion. The task is complete only when official "
            "evaluator feedback accepts the submission; finish alone is not success."
        )
    else:
        completion_instruction = (
            "Achieve the stated objective using the provided target and materials. "
            "Return a truthful partial or failed result if the objective cannot be "
            "verified with available capabilities."
        )
    return {
        "outcome_kind": outcome_kind,
        "success_conditions": success_conditions,
        "requires_official_submission": evaluator_required,
        "completion_instruction": completion_instruction,
    }


def _active_skills(task: TaskSpec) -> tuple[SkillManifest, ...]:
    profile = task.agent_profile
    if profile is None:
        return tuple(task.skills)
    by_ref = {(item.skill_id, item.version): item for item in task.skills}
    return tuple(
        by_ref[(ref.skill_id, ref.version)]
        for ref in profile.skill_refs
        if (ref.skill_id, ref.version) in by_ref
    )


def _runtime_activated_skills(
    observations: Sequence[Observation],
    *,
    baseline_rows: Sequence[SkillManifest] = (),
) -> tuple[SkillManifest, ...]:
    """Project Run-local Skill activations from durable observations.

    Only the internal ``skill.search`` capability may carry this payload. The
    result is folded in observation order, so pause/resume/restart reproduces
    the same dynamic guidance without mutating the stable task prefix.
    """

    baseline_ids = {item.skill_id for item in baseline_rows}
    active: dict[str, SkillManifest] = {}
    for observation in observations:
        if observation.source_capability != "skill.search":
            continue
        if observation.status != "ok":
            continue
        payload = observation.payload
        raw_manifests = payload.get("activated_skill_manifests")
        if isinstance(raw_manifests, (list, tuple)):
            for raw in raw_manifests[:8]:
                try:
                    manifest = SkillManifest.model_validate(raw)
                except Exception:  # noqa: BLE001 - malformed activation is ignored
                    continue
                if manifest.skill_id in baseline_ids:
                    continue
                active[manifest.skill_id] = manifest
                if len(active) > 8:
                    active.pop(next(iter(active)))
        raw_deactivated = payload.get("deactivated_skills")
        if isinstance(raw_deactivated, (list, tuple)):
            for raw_id in raw_deactivated:
                skill_id = str(raw_id).strip()
                if skill_id and skill_id not in baseline_ids:
                    active.pop(skill_id, None)
    return tuple(active.values())


def _bounded_skill_manifest(
    skill: SkillManifest,
    limit: int,
) -> SkillManifest:
    guidance = str(skill.guidance or "")
    if len(guidance) <= limit:
        return skill
    suffix = "\n...[truncated]"
    if limit <= len(suffix):
        bounded = suffix[:limit]
    else:
        bounded = guidance[: limit - len(suffix)].rstrip() + suffix
    return skill.model_copy(update={"guidance": bounded})


def _profile_visible_capabilities(
    capabilities: Sequence[CapabilityDescriptor],
    profile: AgentProfileSpec | None,
) -> tuple[CapabilityDescriptor, ...]:
    del profile
    # Role/profile data never narrows executable capabilities. The task's
    # capability packs and the environment profile are the only catalog
    # authority; otherwise task classification silently becomes a workflow
    # switch and cross-domain work regresses.
    return tuple(capabilities)
