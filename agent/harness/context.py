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
    Observation,
    RunContextCompaction,
    SkillManifest,
    TaskSpec,
)

from agent.kernel.capability_policy import capabilities_after_preflight
from agent.kernel.live_context import model_visible_live_context
from agent.harness.prompt_composer import PromptComposer
from agent.harness.proof_graph import build_proof_context
from agent.harness.evaluator_feedback_projection import (
    project_model_visible_evaluator_feedback,
)
from agent.harness.model_route_context import model_route_manifest, model_route_manifest_json
from agent.harness.runtime_guidance import append_operational_guidance
from agent.runtime.coverage_context import (
    coverage_blueprint_refs,
    coverage_gap_dimensions,
    coverage_rubric_items,
)
from agent.runtime.task_context_projection import (
    project_material_context_entries,
    task_outcome_projection,
    task_scope_values,
)
from agent.verification.evidence_redaction import (
    is_model_flag_literal,
    redact_evidence_text,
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
    raw = str(text or "")
    stripped = raw.strip()
    if not stripped:
        return raw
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
    return redact_evidence_text(
        raw,
        max(4096, len(raw) * 2),
        preserve_flags=True,
    )


def _redact_payload(value: Any, *, key: str = "") -> Any:
    if key and _sensitive_key(key):
        if isinstance(value, str) and is_model_flag_literal(value):
            return redact_evidence_text(
                value,
                max(4096, len(value) * 2),
                preserve_flags=True,
            )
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
        arguments = action.get("arguments")
        if isinstance(arguments, Mapping) and arguments.get("proof_plan"):
            payload["proof_plan"] = arguments["proof_plan"]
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
        "output_excerpt": _observation_output_excerpt(item, output_excerpt_chars),
        "target": _redact(item.target),
        "trust_level": "target" if item.trust_level == "capability" else item.trust_level,
        "has_evidence": bool(item.evidence_refs),
        "has_artifact": bool(item.artifact_refs),
    }
    if artifact_ref:
        result["artifact_ref"] = artifact_ref
    return result


def _observation_output_excerpt(item: Observation, limit: int) -> str:
    value = item.payload.get("output_excerpt")
    if not value and isinstance(item.payload.get("content"), str):
        value = item.payload.get("content")
    return _redact(_bounded_excerpt(str(value or ""), limit))


def _memory_record_projection(item: Mapping[str, Any]) -> dict[str, Any]:
    raw_artifacts = item.get("artifact_refs") or ()
    if isinstance(raw_artifacts, (list, tuple)):
        artifact_refs = tuple(
            _redact(str(ref)[:160])
            for ref in raw_artifacts[:4]
            if str(ref).strip()
        )
    else:
        artifact_refs = ()
    try:
        confidence = float(item.get("confidence", 0.5))
    except (TypeError, ValueError, OverflowError):
        confidence = 0.5
    confidence = max(0.0, min(1.0, confidence))
    projection = {
        "scope": _redact(
            str(item.get("layer") or item.get("scope") or "unspecified")[:40]
        ),
        "kind": _redact(str(item.get("kind") or "")[:80]),
        "target": _redact(str(item.get("target") or "")[:240]),
        "summary": _redact(str(item.get("summary") or "")[:240]),
        "source": _redact(
            str(item.get("source_kind") or item.get("source") or "unspecified")[:80]
        ),
        "source_ref": _redact(str(item.get("source_ref") or "")[:160]),
        "trust": _redact(
            str(item.get("trust_status") or item.get("trust") or "candidate")[:40]
        ),
        "confidence": round(confidence, 3),
        "created_at": str(item.get("created_at") or ""),
    }
    if item.get("expires_at"):
        projection["expires_at"] = str(item.get("expires_at"))
    if item.get("promoted_by"):
        projection["verified_by"] = _redact(str(item.get("promoted_by"))[:80])
    if artifact_refs:
        projection["artifact_refs"] = artifact_refs
    return projection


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
        outcome = task_outcome_projection(task)
        profile = task.agent_profile
        active_skills = _active_skills(task)
        project_materials = project_material_context_entries(task)
        blueprint_refs = coverage_blueprint_refs(task)
        coverage_rubric = coverage_rubric_items(task)
        available_roles = self._available_roles(task)
        live_context = model_visible_live_context(task)
        scope_targets = tuple(
            _redact(item)
            for item in task_scope_values(
                task,
                "scope_targets",
                fallback=task.target,
            )
        )
        resource_scope_targets = tuple(
            _redact(item)
            for item in task_scope_values(
                task,
                "resource_scope_targets",
                fallback="",
                explicit=task.resource_scope_targets,
            )
        )
        prefix = {
            "objective": task.objective,
            "response_language": task.response_language,
            "task_type": task.task_type,
            "target": task.target,
            "scope_targets": " | ".join(scope_targets),
            "resource_scope_targets": " | ".join(resource_scope_targets),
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
            "available_model_routes": model_route_manifest_json(task),
            "project_materials": json.dumps(
                [
                    item.model_dump(mode="json")
                    for item in project_materials
                ],
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ),
            "coverage_blueprint_refs": " | ".join(blueprint_refs),
            "coverage_rubric": json.dumps(
                [
                    item.model_dump(mode="json")
                    for item in coverage_rubric
                ],
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ),
            "live_context": (
                json.dumps(
                    live_context.model_dump(mode="json"),
                    ensure_ascii=False,
                    sort_keys=True,
                    separators=(",", ":"),
                )
                if live_context is not None
                else ""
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
        context_compaction: RunContextCompaction | Mapping[str, Any] | None = None,
        remaining_steps: int | None = None,
        runtime_guidance: Sequence[str] = (),
    ) -> ModelVisibleContext:
        outcome = task_outcome_projection(task)
        profile = task.agent_profile
        live_context = model_visible_live_context(task)
        active_skills = _active_skills(task)
        project_materials = project_material_context_entries(task)
        blueprint_refs = coverage_blueprint_refs(task)
        coverage_rubric = coverage_rubric_items(task)
        coverage_gaps = coverage_gap_dimensions(task, observations)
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
        proof_context = build_proof_context(
            task=task, observations=observations,
            evidence_limit=evidence_limit, observation_limit=recent_limit,
            latest_evaluator_feedback=latest_evaluator_feedback,
            pending_mutation_ids=pending_mutation_ids,
            transcript=transcript,
            redact=_redact,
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
                    f"response_language={task.response_language}\n"
                    f"target={task.target}\n"
                    f"task_type={task.task_type}\n"
                    f"outcome_kind={outcome['outcome_kind']}"
                ),
            )
            prompt_bundle_hash = prompt_bundle.bundle_hash
        recent = proof_context.recent_observations
        reflections = tuple(
            _redact(item.summary[: min(self.summary_chars, 200)])
            for item in observations
            if item.kind == "reflection" and item.summary
        )
        recent_reflections = reflections[-reflection_limit:]
        compaction = (
            context_compaction
            if isinstance(context_compaction, RunContextCompaction)
            else RunContextCompaction.model_validate(context_compaction)
            if context_compaction is not None
            else None
        )
        if compaction is not None:
            if compaction.run_id != run_id:
                raise ValueError("context compaction belongs to another run")
            if not transcript:
                raise ValueError("context compaction references missing transcript")
            if compaction.through_entry_count >= len(transcript):
                raise ValueError(
                    "context compaction does not retain a valid transcript tail"
                )
        visible_observation_ids: set[str] = set()
        if transcript:
            history_items: list[dict[str, Any]] = []
            if compaction is not None:
                history_items.append(
                    {
                        "entry_type": "checkpoint",
                        "step": compaction.through_turn,
                        "checkpoint": {
                            "generation": compaction.generation,
                            "summary": _redact_payload(compaction.summary),
                        },
                    }
                )
                transcript = tuple(transcript)[compaction.through_entry_count :]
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
                if item.observation_id:
                    visible_observation_ids.add(item.observation_id)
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
            visible_observation_ids = {
                item.observation_id for item in observations if item.observation_id
            }
        memory_records = tuple(
            item
            for item in memory_records
            if not (
                isinstance(item, Mapping)
                and str(item.get("layer") or item.get("scope") or "")
                .strip()
                .casefold()
                == "agent_instance"
                and str(item.get("source_observation_id") or "").strip()
                in visible_observation_ids
            )
        )
        evidence_pointers = [
            {
                "kind": evidence.kind,
                "target": _redact(evidence.target[:160]),
                "summary": _redact(evidence.summary[:160]),
                "artifact_available": evidence.artifact is not None,
                "artifact_ref": getattr(evidence.artifact, "artifact_id", ""),
            }
            for evidence in proof_context.evidence_refs
        ]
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
        capability_guidance = append_operational_guidance(
            capability_guidance,
            task=task,
            recent=recent,
        )
        capability_guidance = (*capability_guidance, *proof_context.guidance)
        if profile is not None:
            capability_guidance = (
                *capability_guidance,
                *(
                    f"Tool policy denies {item.capability_id}: calling it returns "
                    "policy_blocked; use another available capability."
                    for item in visible_capabilities
                    if not profile.tool_policy.allows(item)
                ),
            )
        if project_materials:
            capability_guidance = (
                *capability_guidance,
                (
                    "Project material entries are workspace paths, not persisted "
                    "artifact IDs. Read them with whitebox.file.read or a domain "
                    "capability that accepts a workspace path. artifact.read only "
                    "accepts an artifact_id from evidence_pointers/artifact_refs and "
                    "never a workspace path."
                ),
            )
        if any(
            observation.status == "ok"
            and observation.source_capability
            not in {"", "artifact.read", "whitebox.file.read"}
            and observation.evidence_refs
            for observation in observations
        ):
            capability_guidance = (
                *capability_guidance,
                (
                    "A domain capability already returned an evidence-bound result. "
                    "Use its observation or referenced artifact; do not re-read the same "
                    "raw inputs with generic file tools unless required data is missing "
                    "or truncated. Keep claims concise and assert only fields directly "
                    "visible in the cited bounded evidence; detailed context belongs in "
                    "the final report only when evidence supports it."
                ),
            )
        if any(
            item.kind == "verdict" and item.status == "ok" for item in observations
        ):
            capability_guidance = (
                *capability_guidance,
                (
                    "At least one evidence-bound claim has been accepted by Judge. "
                    "If the accepted claims cover the objective, call finish now "
                    "instead of continuing optional exploration."
                ),
            )
        recent_verdicts = [item for item in observations if item.kind == "verdict"]
        if recent_verdicts and recent_verdicts[-1].status == "error":
            capability_guidance = (
                *capability_guidance,
                (
                    "The latest claim was rejected by Judge. Revise it to assert "
                    "only fields directly visible in the cited bounded evidence; "
                    "remove unobserved or truncated details, cite the specific "
                    "observation or artifact containing each fact, and record one "
                    "concise corrective claim instead of repeating rejected wording."
                ),
            )
        if (
            remaining_steps is not None
            and remaining_steps <= 5
            and not runtime_guidance
        ):
            capability_guidance = (
                *capability_guidance,
                (
                    f"Only {remaining_steps} steps remain. Stop optional exploration, "
                    "record any missing comprehensive evidence-grounded claim now, "
                    "and reserve the final step for finish."
                ),
            )
        if pending_mutation_ids:
            pending_ids = {str(item) for item in pending_mutation_ids}
            pending_targets: list[str] = []
            for observation in observations:
                payload = (
                    observation.payload
                    if isinstance(observation.payload, Mapping)
                    else {}
                )
                markers = {
                    str(payload.get("mutation_id") or ""),
                    str(payload.get("cleanup_for") or ""),
                }
                if (
                    markers & pending_ids
                    and observation.target
                    and str(observation.target) not in pending_targets
                ):
                    pending_targets.append(str(observation.target)[:320])
            capability_guidance = (
                *capability_guidance,
                (
                    "A previous action may have changed target state. Assess the "
                    "current state, perform an ordinary compensating action on the "
                    "same target to restore the target if needed, then perform a "
                    "fresh read-only readback to confirm the result."
                ),
                *(
                    "Pending mutation readback must be a fresh read-only "
                    f"observation of exactly this target: {target}. A different "
                    "path, query or URL does not close the mutation."
                    for target in pending_targets[:4]
                ),
            )
        if runtime_guidance:
            capability_guidance = (
                *capability_guidance,
                *(
                    _redact(str(item)[:1000])
                    for item in tuple(runtime_guidance)[:8]
                    if str(item).strip()
                ),
            )
        evaluator_feedback = project_model_visible_evaluator_feedback(
            latest_evaluator_feedback,
            redact=_redact,
            summary_chars=self.summary_chars,
        )
        return ModelVisibleContext(
            run_id=run_id,
            step=step,
            remaining_steps=remaining_steps,
            objective=task.objective,
            response_language=task.response_language,
            requires_user_reports=bool(task.metadata.get("require_user_reports")),
            target=task.target,
            target_lifecycle=task.target_lifecycle.value,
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
            available_model_routes=model_route_manifest(task),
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
                    "output_excerpt": _observation_output_excerpt(
                        item, self.output_excerpt_chars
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
                _memory_record_projection(item)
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
            project_materials=project_materials,
            latest_evaluator_feedback=evaluator_feedback,
            live_context=live_context,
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
                coverage_blueprint_refs=blueprint_refs,
                coverage_rubric=coverage_rubric,
                coverage_gaps=coverage_gaps,
                open_requirements=proof_context.open_requirements,
                verified_facts=proof_context.verified_facts,
                next_evidence_checks=proof_context.next_evidence_checks,
                proof_frontier=proof_context.proof_frontier,
                proof_branch_count=proof_context.proof_branch_count,
                proof_branch_satisfied_count=(
                    proof_context.proof_branch_satisfied_count
                ),
                proof_selection_mode=proof_context.selection_mode,
                proof_node_count=proof_context.node_count,
                proof_edge_count=proof_context.edge_count,
                proof_requirement_open_count=proof_context.open_requirement_count,
                proof_requirement_satisfied_count=(
                    proof_context.satisfied_requirement_count
                ),
            ),
            guidance=capability_guidance,
        )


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
