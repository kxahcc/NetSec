"""Worker-side composition for the active persistent Host target session."""

from __future__ import annotations

import json
import hashlib
import copy
import threading
import time
import uuid
from dataclasses import dataclass
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import quote, urlparse

from agent.core.tool_call import (
    internal_tool_id_from_function_name,
    normalize_dynamic_tool_call_arguments,
    tool_call_arguments,
    tool_call_function_name,
)
from agent.core.redaction import redact_secrets
from netsec_legacy_v2_runtime.host_target_adapters import HostToolGatewayAdapter
from netsec_legacy_v2_runtime.host_target_context import (
    HostTargetPromptAssembler,
    HostTargetPromptModelAdapter,
)
from netsec_legacy_v2_runtime.host_target_loop import (
    HostTargetLoopResult,
    HostTargetLoopRunner,
    HostTargetLoopState,
    reopen_failed_host_target_after_resume,
    reopen_host_settlement_after_budget_raise,
    settlement_reading,
)
from netsec_agent_framework.tool_gateway import (
    ExecutionCancellation,
    ToolRuntimeCallableGateway,
)

from netsec_legacy_v2_runtime.host_target_composition import build_control_plane_claim_judge
from netsec_control_plane.browser_sessions import (
    arguments_request_explicit_anonymous,
    authenticated_session_is_fresh,
)
from netsec_control_plane.coverage_guidance import coverage_gap_guidance
from netsec_control_plane.costing import estimate_llm_cost
from netsec_control_plane.judgement_ledger import (
    accepted_evidence_shapes_for_class,
    canonicalize_judgement_item,
)
from .runner_helpers import _prompt_prefix_diagnostics, prompt_segment_names
from netsec_control_plane.runtime_status import (
    build_runtime_metadata,
    process_memory_snapshot,
    release_process_memory,
)
from netsec_control_plane.shape_vocabulary import (
    CUSTOM_SHAPE_PLACEHOLDER,
    EVIDENCE_SHAPE_NAMES,
    custom_shape_name,
)
from netsec_control_plane.surface_discovery import MAX_ARTIFACT_BYTES, attach_surface_observations

_HOST_TARGET_SESSION_MIN_TOOL_CALLS = 256
_HOST_TARGET_PROOF_TURN_FLOOR = 96
_CLAIM_JUDGE_MAX_ATTEMPTS = 2
_CLAIM_JUDGE_BATCH_SIZE = 2
_CLAIM_JUDGE_BATCH_MAX_SOURCE_CHARS = 6_000
_JUDGE_EVIDENCE_CATALOG_LIMIT = 64
_JUDGE_EVIDENCE_CATALOG_CHUNK_SIZE = 16
_JUDGE_CONVERSATION_MAX_MESSAGES = 24
_JUDGE_CONVERSATION_KEEP_MESSAGES = 8
_HOST_TARGET_HEARTBEAT_INTERVAL_SECONDS = 30.0
_SOURCE_USAGE_ITEM_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "claim_id": {"type": "string", "minLength": 1, "maxLength": 240},
        "scope": {"type": "string", "enum": ["claim", "session"]},
        "class": {"type": "string", "maxLength": 100},
        "sources": {
            "type": "array",
            "maxItems": 8,
            # Model-authored rows may include a qualified alias such as
            # ``knowledge:kb-id``; the loop normalizer separates that into the
            # kind and source_refs. Keep the protocol tolerant while still
            # bounding output size.
            "items": {"type": "string", "maxLength": 240},
        },
        "source_refs": {
            "type": "array",
            "maxItems": 12,
            "items": {"type": "string", "maxLength": 240},
        },
        "query": {"type": "string", "maxLength": 400},
        "outcome": {"type": "string", "maxLength": 600},
        "no_source_reason": {"type": "string", "maxLength": 600},
    },
    "required": ["claim_id"],
}
_DEFERRED_COVERAGE_ITEM_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "debt_id": {"type": "string", "minLength": 1, "maxLength": 240},
        "kind": {"type": "string"},
        "target": {"type": "string"},
        "method": {"type": "string"},
        "mechanism_class": {"type": "string"},
        "basis": {
            "type": "array",
            "minItems": 1,
            "maxItems": 12,
            "items": {"type": "string", "maxLength": 400},
        },
        "evidence_refs": {
            "type": "array",
            "minItems": 1,
            "maxItems": 16,
            "items": {"type": "string", "maxLength": 400},
        },
        "reason": {"type": "string", "minLength": 1, "maxLength": 800},
        "unresolved_effect": {
            "type": "string",
            "minLength": 1,
            "maxLength": 800,
        },
        "risk_rationale": {
            "type": "string",
            "minLength": 1,
            "maxLength": 800,
        },
    },
    "required": [
        "debt_id",
        "basis",
        "evidence_refs",
        "reason",
        "unresolved_effect",
        "risk_rationale",
    ],
}
_HOST_TARGET_CONTROL_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "type": "function",
        "function": {
            "name": "submit_claims",
            "description": (
                "Submit one or more evidence-ready claims to the independent Judge. "
                "Call only when current_target_state.allowed_decisions contains "
                "submit_claims and either ready_obligation_ids or "
                "claim_ready_opportunity_ids is non-empty; never emit an empty "
                "claim_submissions array. For an evidence opportunity, set "
                "obligation_id=opportunity:<id> and copy its exact target, input "
                "identity and evidence_refs. Keep reason under 80 words and do "
                "not duplicate the report body in reason. For authentication-boundary "
                "claims set auth_scope from the cited facts and never assume anonymity."
            ),
            "parameters": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "reason": {"type": "string", "maxLength": 800},
                    "phase_label": {"type": "string", "enum": ["validate", "verify", "close"]},
                    "claim_submissions": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 8,
                        "items": {
                            "type": "object",
                            "additionalProperties": True,
                            "properties": {
                                "obligation_id": {"type": "string"},
                                "target": {"type": "string"},
                                "method": {"type": "string"},
                                "parameter": {"type": "string"},
                                "claim_class": {"type": "string"},
                                "auth_scope": {
                                    "type": "string",
                                    "enum": [
                                        "anonymous",
                                        "session_attached",
                                        "credentialed_request",
                                        "unknown",
                                    ],
                                },
                                "claim": {"type": "string", "maxLength": 1800},
                                "evidence_refs": {
                                    "type": "array",
                                    "maxItems": 16,
                                    "items": {"type": "string"},
                                },
                                "report_fields": {
                                    "type": "object",
                                    "additionalProperties": True,
                                    "properties": {
                                        "title": {"type": "string", "maxLength": 300},
                                        "description": {"type": "string", "maxLength": 1200},
                                        "risk_level": {"type": "string", "maxLength": 80},
                                        "cwe": {"type": "string", "maxLength": 80},
                                        "cvss": {"type": "string", "maxLength": 300},
                                        "impact": {"type": "string", "maxLength": 900},
                                        "poc": {"type": "string", "maxLength": 1800},
                                        "repro": {"type": "string", "maxLength": 900},
                                        "remediation": {"type": "string", "maxLength": 900},
                                    },
                                    "required": [
                                        "title",
                                        "description",
                                        "risk_level",
                                        "cvss",
                                        "impact",
                                        "poc",
                                        "remediation",
                                    ],
                                },
                            },
                            "required": ["obligation_id", "target", "method", "parameter", "claim_class", "claim", "evidence_refs", "report_fields"]
                        }
                    },
                    "source_usage": {
                        "type": "array",
                        "maxItems": 8,
                        "items": _SOURCE_USAGE_ITEM_SCHEMA,
                    }
                },
                "required": ["reason", "phase_label", "claim_submissions"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "record_state",
            "description": (
                "Persist bounded applicability, surface-review, explicit coverage "
                "deferral or source-attribution "
                "facts without testing new target surfaces. Include at least one "
                "actual typed record; counts or a prose summary alone are invalid. "
                "Use source_usage with claim_id=session after a Skill, knowledge or "
                "MCP result materially shaped (or was explicitly evaluated and did "
                "not shape) the current strategy."
            ),
            "parameters": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "reason": {"type": "string"},
                    "phase_label": {"type": "string", "enum": ["validate", "verify", "close"]},
                    "applicability_records": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 16,
                        "items": {
                            "type": "object",
                            "additionalProperties": False,
                            "properties": {
                                "endpoint": {"type": "string", "minLength": 1},
                                "method": {"type": "string"},
                                "location": {"type": "string"},
                                "name": {"type": "string", "minLength": 1},
                                "classes": {
                                    "type": "array",
                                    "items": {"type": "string"},
                                },
                                "narrowed": {
                                    "type": "array",
                                    "items": {"type": "string"},
                                },
                                "basis": {
                                    "type": "array",
                                    "minItems": 1,
                                    "items": {"type": "string"},
                                },
                                "reason": {"type": "string", "minLength": 1},
                            },
                            "required": [
                                "endpoint",
                                "name",
                                "basis",
                                "reason",
                            ],
                        },
                    },
                    "surface_review_records": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 16,
                        "items": {
                            "type": "object",
                            "additionalProperties": False,
                            "properties": {
                                "endpoint": {"type": "string", "minLength": 1},
                                "method": {"type": "string", "minLength": 1},
                                "disposition": {
                                    "type": "string",
                                    "enum": [
                                        "tested",
                                        "not_applicable",
                                        "blocked",
                                        "out_of_scope",
                                        "duplicate",
                                    ],
                                },
                                "basis": {
                                    "type": "array",
                                    "minItems": 1,
                                    "items": {"type": "string"},
                                },
                                "evidence_refs": {
                                    "type": "array",
                                    "items": {"type": "string"},
                                },
                                "reason": {"type": "string", "minLength": 1},
                            },
                            "required": [
                                "endpoint",
                                "method",
                                "disposition",
                                "basis",
                                "reason",
                            ],
                        },
                    },
                    "deferred_coverage_records": {
                        "type": "array",
                        "maxItems": 16,
                        "items": _DEFERRED_COVERAGE_ITEM_SCHEMA,
                    },
                    "input_unit_updates": {"type": "array", "items": {"type": "object"}},
                    "surface_endpoint_updates": {"type": "array", "items": {"type": "object"}},
                    "source_usage": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 8,
                        "items": _SOURCE_USAGE_ITEM_SCHEMA,
                    },
                },
                "required": ["reason", "phase_label"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "finish",
            "description": (
                "Finish when the canonical frontier is safe, or in settlement when no "
                "remaining evidence supports another claim. A partial finish is valid "
                "only in settlement; blocking and deferred debt are preserved explicitly "
                "in the report. Use deferred_coverage_records only for exact already-observed "
                "debt IDs that cannot be proven before the tool boundary; a deferral is "
                "unresolved risk, never proof. Include structured applicability or "
                "surface-review dispositions in the same call when they triage already-observed "
                "debt. During proof, blocking debt must be resolved first."
            ),
            "parameters": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "reason": {"type": "string"},
                    "phase_label": {"type": "string", "enum": ["verify", "close"]},
                    "applicability_records": {
                        "type": "array",
                        "maxItems": 16,
                        "items": {
                            "type": "object",
                            "additionalProperties": False,
                            "properties": {
                                "endpoint": {"type": "string", "minLength": 1},
                                "method": {"type": "string"},
                                "location": {"type": "string"},
                                "name": {"type": "string", "minLength": 1},
                                "classes": {"type": "array", "items": {"type": "string"}},
                                "narrowed": {"type": "array", "items": {"type": "string"}},
                                "basis": {"type": "array", "minItems": 1, "items": {"type": "string"}},
                                "reason": {"type": "string", "minLength": 1},
                            },
                            "required": ["endpoint", "name", "basis", "reason"],
                        },
                    },
                    "surface_review_records": {
                        "type": "array",
                        "maxItems": 16,
                        "items": {
                            "type": "object",
                            "additionalProperties": False,
                            "properties": {
                                "endpoint": {"type": "string", "minLength": 1},
                                "method": {"type": "string", "minLength": 1},
                                "disposition": {
                                    "type": "string",
                                    "enum": [
                                        "tested",
                                        "not_applicable",
                                        "blocked",
                                        "out_of_scope",
                                        "duplicate",
                                    ],
                                },
                                "basis": {"type": "array", "minItems": 1, "items": {"type": "string"}},
                                "evidence_refs": {"type": "array", "items": {"type": "string"}},
                                "reason": {"type": "string", "minLength": 1},
                            },
                            "required": [
                                "endpoint",
                                "method",
                                "disposition",
                                "basis",
                                "reason",
                            ],
                        },
                    },
                    "deferred_coverage_records": {
                        "type": "array",
                        "maxItems": 16,
                        "items": _DEFERRED_COVERAGE_ITEM_SCHEMA,
                    },
                    "partial_closeout": {
                        "type": "object",
                        "additionalProperties": False,
                        "properties": {
                            "unresolved_effect": {
                                "type": "string",
                                "minLength": 1,
                                "maxLength": 1200,
                            },
                            "risk_rationale": {
                                "type": "string",
                                "minLength": 1,
                                "maxLength": 1200,
                            },
                            "evidence_refs": {
                                "type": "array",
                                "maxItems": 16,
                                "items": {"type": "string", "minLength": 1},
                            },
                        },
                        "required": ["unresolved_effect", "risk_rationale"],
                    },
                },
                "required": ["reason", "phase_label"]
            }
        }
    },
)
_HOST_TARGET_RESIDENT_TOOL_IDS = frozenset(
    {
        # The stable protocol is deliberately small.  Generic/provider-cache
        # cost exploded when 23 full schemas were resident on every turn; r42
        # carried 37K characters of tool schemas before target state.  A mature
        # Agent discovers the long tail through tool_search/tool_detail and calls
        # it through tool_call.  Only capabilities used to establish context,
        # authenticate, execute a bounded control and inspect evidence remain
        # resident.
        "tool_search",
        "tool_detail",
        "tool_call",
        "resource_read",
        "skill_search",
        "skill_load",
        "knowledge_search",
        "run_history_search",
        "curl_http_probe",
        "http_state_change_workflow",
        # These are the first-choice evidence producers for the core Web
        # mechanisms. Keeping them resident avoids an extra search/detail round
        # trip on every run while remaining stable, cacheable prompt prefixes.
        "sqlmap_safe_probe",
        "browser_verify",
        "web_login_form",
    }
)
_HOST_TARGET_DIRECT_EXTERNAL_MCP_LIMIT = 2
_HOST_TARGET_TOOL_CONTRACT_HINTS = {
    "curl_http_probe": (
        "Use for state-neutral discovery/fallback. POST, PUT, PATCH, DELETE or "
        "other durable target writes must use http_state_change_workflow."
    ),
    "browser_verify": (
        "Use for browser observation or execution assertions. Durable browser "
        "state changes must use http_state_change_workflow with rollback proof. "
        "A transient POST form whose script/client effect is produced by the "
        "submitted response can be proved directly with fill/click/expect."
    ),
    "http_state_change_workflow": (
        "Use for durable cross-request writes, not every POST. Every HTTP stage "
        "accepts scalar or array query_params. For credential changes include "
        "baseline, change, post-change readback, "
        "rollback, and the same readback after rollback. For stored client-side "
        "execution, set effect_probe to browser_verify while the write is still "
        "present; rollback remains mandatory and executes afterward. For CSRF, "
        "supply cross_site_origin with a foreign http(s) origin while the change "
        "carries the existing session Cookie and no anti-CSRF token."
    ),
    "resource_read": (
        "Prefer typed facts and read receipts; read an exact artifact or virtual "
        "resource only when its bytes are still needed."
    ),
}
_HOST_TARGET_PROVIDER_STATE_FIELDS = frozenset(
    {
        "applicability_records",
        "surface_review_records",
        "deferred_coverage_records",
        "input_unit_updates",
        "surface_endpoint_updates",
        "target_resource_updates",
        "target_relation_updates",
        "target_flow_updates",
        "hypothesis_updates",
        "source_usage",
    }
)


def _host_target_lease_context(
    task: Mapping[str, Any],
    config: Any,
) -> tuple[str, str, int]:
    """Return the claim identity needed to keep a Host lease fresh."""

    lease = task.get("lease") if isinstance(task.get("lease"), Mapping) else {}
    lease_id = str(lease.get("lease_id") or task.get("lease_id") or "")
    holder_id = str(
        lease.get("holder_id")
        or task.get("holder_id")
        or "embedded_agent_worker"
    )
    try:
        ttl_seconds = int(getattr(config, "ttl_seconds", 0) or 0)
    except (TypeError, ValueError):
        ttl_seconds = 0
    return lease_id, holder_id, ttl_seconds


def _post_host_target_heartbeat(
    client: Any,
    task_path: str,
    *,
    lease_id: str,
    holder_id: str,
    ttl_seconds: int,
    actor_id: str,
    message: str,
) -> None:
    if not lease_id:
        return
    try:
        client.post_json(
            f"{task_path}:heartbeat",
            {
                "lease_id": lease_id,
                "holder_id": holder_id,
                "ttl_seconds": ttl_seconds,
                "actor_id": actor_id,
                "message": message,
            },
        )
    except Exception:  # noqa: BLE001 - heartbeat must never abort target work.
        return


@contextmanager
def _host_target_lease_heartbeat(
    client: Any,
    task_path: str,
    *,
    lease_id: str,
    holder_id: str,
    ttl_seconds: int,
    actor_id: str,
    turn_index: int,
    activity: str,
):
    """Keep the authoritative Host claim alive through model/tool calls.

    The Host target loop calls a provider and specialist tools directly instead
    of the generic model-turn path.  Without a background lease heartbeat a
    model call or browser/validator invocation longer than the lease TTL looked
    dead, another runner claimed the same run, and the late original worker
    could terminalize or contaminate a healthy session.
    """

    if not lease_id:
        yield
        return
    stop = threading.Event()

    def keepalive() -> None:
        _post_host_target_heartbeat(
            client,
            task_path,
            lease_id=lease_id,
            holder_id=holder_id,
            ttl_seconds=ttl_seconds,
            actor_id=actor_id,
            message=f"host target {activity} turn {turn_index}",
        )
        while not stop.wait(_HOST_TARGET_HEARTBEAT_INTERVAL_SECONDS):
            _post_host_target_heartbeat(
                client,
                task_path,
                lease_id=lease_id,
                holder_id=holder_id,
                ttl_seconds=ttl_seconds,
                actor_id=actor_id,
                message=f"host target {activity} turn {turn_index}",
            )

    thread = threading.Thread(
        target=keepalive,
        name=f"netsec-host-heartbeat-{activity}",
        daemon=True,
    )
    thread.start()
    try:
        yield
    finally:
        stop.set()
        thread.join(timeout=2.0)


def _host_target_model_tools(
    tools: Sequence[Mapping[str, Any]],
) -> tuple[Mapping[str, Any], ...]:
    """Keep only the run-stable Host starting kit in the provider payload.

    The runtime envelope can carry additional phase/product schemas. Re-sending
    those on every Host turn defeated the resident catalog and made tool schemas
    larger than the actual target state. Any omitted capability remains
    reachable through tool_search/tool_detail/tool_call.
    """

    selected: list[Mapping[str, Any]] = []
    external_count = 0
    for tool in tools:
        function = tool.get("function") if isinstance(tool.get("function"), Mapping) else {}
        name = str(function.get("name") or tool.get("tool_id") or "").strip()
        canonical = internal_tool_id_from_function_name(name) or name
        if canonical in _HOST_TARGET_RESIDENT_TOOL_IDS:
            row = copy.deepcopy(dict(tool))
            hint = _HOST_TARGET_TOOL_CONTRACT_HINTS.get(canonical)
            function_row = row.get("function")
            if hint and isinstance(function_row, dict):
                description = str(function_row.get("description") or "").strip()
                function_row["description"] = (
                    f"{description} {hint}".strip()
                )
            selected.append(row)
        elif (
            canonical.startswith("external_mcp:")
            and external_count < _HOST_TARGET_DIRECT_EXTERNAL_MCP_LIMIT
        ):
            selected.append(tool)
            external_count += 1
    return tuple(selected)


def _host_target_turn_budget(value: Any, *, fallback: Any) -> int:
    """Give a persistent target session its proof budget without shrinking.

    The generic task limit was 24/32 turns and measured too short once a Host
    r56 reached 64 proof turns with only 12 of 29 endpoints investigated and 16
    live coverage requirements. A 96-turn floor covers one application-sized
    target while the separate ten-turn closure window handles claims, bounded
    repair and reporting without reopening proof.
    """

    try:
        declared = int(value or fallback or 0)
    except (TypeError, ValueError):
        declared = 0
    return max(_HOST_TARGET_PROOF_TURN_FLOOR, declared)


def _merge_host_target_envelope_budget(
    state_budget: Mapping[str, Any],
    envelope_budget: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Merge one claim envelope without shrinking an explicit resume allowance."""

    merged = dict(state_budget)
    for key, value in (envelope_budget or {}).items():
        key = str(key)
        if key not in {
            "max_tool_calls",
            "context_budget_tokens",
            "output_budget_tokens",
            "per_run_token_budget",
            "engagement_uncached_remaining",
        }:
            continue
        if key == "max_tool_calls":
            merged[key] = max(
                _non_negative_int(merged.get(key)),
                _non_negative_int(value),
            )
        else:
            merged[key] = value
    return merged


def _apply_host_target_turn_budget(
    state: HostTargetLoopState,
    *,
    fallback: Any,
) -> None:
    """Apply the one authoritative turn-limit policy for a Host claim."""

    if bool(state.budget.get("settlement_mode")):
        declared = _non_negative_int(state.budget.get("max_turns") or fallback)
        state.budget["max_turns"] = max(1, declared)
        proof_turn = _non_negative_int(
            state.budget.get("proof_budget_handoff_turn")
            if "proof_budget_handoff_turn" in state.budget
            else state.budget.get("max_turns")
        )
        settlement_turns = _non_negative_int(
            state.budget.get("max_settlement_turns")
        )
        state.budget["effective_turn_limit"] = max(
            int(state.turn_index) + 1,
            proof_turn + settlement_turns,
        )
        return
    state.budget["max_turns"] = _host_target_turn_budget(
        state.budget.get("max_turns"),
        fallback=fallback,
    )
    state.budget["effective_turn_limit"] = max(
        int(state.budget.get("max_turns") or 0),
        _non_negative_int(state.budget.get("proof_tail_end_turn")),
    )


def _validate_host_target_execution_identity(
    state: HostTargetLoopState,
    *,
    task: Mapping[str, Any],
) -> None:
    """Reject a task/state pairing that would execute another Host run."""

    task_run_id = str(task.get("host_run_id") or "").strip()
    task_metadata = task.get("metadata")
    metadata_run_id = str(
        task_metadata.get("host_run_id") or ""
        if isinstance(task_metadata, Mapping)
        else ""
    ).strip()
    if metadata_run_id and task_run_id and metadata_run_id != task_run_id:
        raise ValueError(
            "task_host_run_identity_mismatch:"
            f"task={task_run_id or '<empty>'}:metadata={metadata_run_id}"
        )
    if not task_run_id:
        raise ValueError("task_host_run_identity_missing")
    if state.host_run_id != task_run_id:
        raise ValueError(
            "target_state_host_run_identity_mismatch:"
            f"task={task_run_id}:state={state.host_run_id or '<empty>'}"
        )
    task_engagement_id = str(task.get("engagement_id") or "").strip()
    if task_engagement_id and state.engagement_id != task_engagement_id:
        raise ValueError(
            "target_state_engagement_identity_mismatch:"
            f"task={task_engagement_id}:state={state.engagement_id or '<empty>'}"
        )


def _seed_host_target_context(
    state: HostTargetLoopState,
    envelope: Mapping[str, Any],
) -> None:
    """Carry the planner's approved methodology into the Host-owned prompt.

    The generic execution envelope already contains forced Skill bodies and
    reviewed Knowledge hits, but the persistent Host loop assembled its own
    prompt and silently dropped them.  That split made the UI report zero
    loaded Skills and zero Knowledge hits even though the planner had supplied
    both.  Copy only bounded excerpts; full bodies remain resource-addressable.
    """

    forced_skills = [
        dict(item)
        for item in (envelope.get("forced_skill_contents") or ())
        if isinstance(item, Mapping) and str(item.get("name") or "").strip()
    ]
    knowledge_rows = [
        dict(item)
        for item in (envelope.get("knowledge_hits") or ())
        if isinstance(item, Mapping)
        and str(item.get("text") or item.get("summary") or "").strip()
    ]
    seed_material = {
        "skills": [
            {
                "name": str(item.get("name") or "").strip(),
                "path": str(item.get("path") or item.get("resource_uri") or ""),
                "body": str(
                    item.get("body") or item.get("guidance") or ""
                )[:1800],
            }
            for item in forced_skills
        ],
        "knowledge": [
            {
                "source_id": str(item.get("source_id") or ""),
                "chunk_id": str(item.get("chunk_id") or ""),
                "text": str(item.get("text") or item.get("summary") or "")[:700],
            }
            for item in knowledge_rows
        ],
    }
    seed_fingerprint = (
        "sha256:"
        + hashlib.sha256(
            json.dumps(
                seed_material,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
    )
    if str(state.budget.get("context_guidance_seed_fingerprint") or "") == seed_fingerprint:
        return
    for raw in forced_skills:
        name = str(raw.get("name") or "").strip()
        if not name or (
            len(state.loaded_skills) >= 4
            and name not in state.loaded_skills
        ):
            continue
        body = str(raw.get("body") or raw.get("guidance") or "").strip()
        state.loaded_skills[name] = {
            "name": name,
            "path": str(raw.get("path") or raw.get("resource_uri") or ""),
            "summary": str(raw.get("description") or raw.get("summary") or "")[:500],
            "guidance": body[:1_800],
            "loaded_by": "context_planner",
        }
    knowledge_hints: list[dict[str, Any]] = []
    for raw in knowledge_rows:
        citation = raw.get("citation") if isinstance(raw.get("citation"), Mapping) else {}
        text = str(raw.get("text") or raw.get("summary") or "").strip()
        if not text:
            continue
        knowledge_hints.append(
            {
                "title": str(raw.get("title") or citation.get("title") or "")[:240],
                "source_id": str(raw.get("source_id") or citation.get("source_id") or "")[:120],
                "chunk_id": str(raw.get("chunk_id") or citation.get("chunk_id") or "")[:160],
                "trust_level": str(raw.get("trust_level") or citation.get("trust_level") or "")[:80],
                "uri": str(raw.get("uri") or citation.get("uri") or "")[:300],
                "excerpt": text[:700],
            }
        )
        if len(knowledge_hints) >= 6:
            break
    if knowledge_hints:
        state.target_state = {
            **state.target_state,
            "knowledge_hints": knowledge_hints,
        }
    state.budget["context_guidance_seeded"] = True
    state.budget["context_guidance_seed_fingerprint"] = seed_fingerprint
    state.budget["context_guidance_skill_count"] = len(state.loaded_skills)
    state.budget["context_guidance_knowledge_count"] = len(knowledge_hints)


def host_target_loop_paths(
    engagement_id: str,
    run_id: str,
) -> tuple[str, str, str]:
    base = (
        f"/engagements/{quote(engagement_id, safe='')}/host-runs/"
        f"{quote(run_id, safe='')}/target-loop"
    )
    return f"{base}/state", f"{base}:checkpoint", f"{base}:complete"


def complete_host_target_session(
    *,
    client: Any,
    task: Mapping[str, Any],
    result: HostTargetLoopResult,
) -> None:
    if result.status not in {
        "finished",
        "budget_exhausted",
        "contract_repair_exhausted",
        "failed",
        "cancelled",
    }:
        return
    engagement_id = str(task.get("engagement_id") or "")
    run_id = str(task.get("host_run_id") or "")
    _state_path, _checkpoint_path, complete_path = host_target_loop_paths(
        engagement_id,
        run_id,
    )
    response = client.post_json(
        complete_path,
        {
            "status": result.status,
            "reason": result.reason,
            "state": result.state.model_dump(mode="json"),
        },
    )
    if isinstance(response, Mapping):
        recorded_status = str(response.get("status") or "").strip()
        if recorded_status and recorded_status != result.status:
            raise RuntimeError(
                "host target completion status mismatch: "
                f"sent={result.status!r} recorded={recorded_status!r}"
            )


def run_host_target_session(
    *,
    client: Any,
    config: Any,
    task: dict[str, Any],
    envelope: dict[str, Any],
    runtime: Any,
    provider: Any,
    provider_meta: Mapping[str, Any],
    judge_provider: Any | None = None,
    judge_provider_meta: Mapping[str, Any] | None = None,
    tools: Sequence[Mapping[str, Any]],
    max_turns: int,
) -> HostTargetLoopResult:
    """Run one persistent Host target claim through the new loop."""

    state_path, checkpoint_path, _complete_path = host_target_loop_paths(
        str(task.get("engagement_id") or config.engagement_id),
        str(task.get("host_run_id") or ""),
    )
    state_payload = client.get_json(state_path)
    state = HostTargetLoopState.model_validate(
        state_payload.get("state") if isinstance(state_payload, Mapping) else {}
    )
    _validate_host_target_execution_identity(state, task=task)
    state.budget["runtime_build"] = build_runtime_metadata()
    model_metadata_keys = (
        "provider",
        "backend",
        "resolved_backend",
        "model",
        "base_url",
        "route",
        "fallback_count",
    )
    state.budget["runtime_model"] = {
        "primary": {
            key: provider_meta.get(key)
            for key in model_metadata_keys
            if provider_meta.get(key) not in (None, "")
        },
        "judge": {
            key: (judge_provider_meta or provider_meta).get(key)
            for key in model_metadata_keys
            if (judge_provider_meta or provider_meta).get(key) not in (None, "")
        },
    }
    # This entrypoint is invoked only after an explicit Host-run start/claim.
    # A failed target loop must be reopened here; relying on task metadata for
    # the rearm marker raced the task update and made prepare-resume a no-op.
    reopen_failed_host_target_after_resume(state)
    live_coverage = _load_host_coverage_gaps(
        client,
        engagement_id=str(task.get("engagement_id") or config.engagement_id),
    )
    if live_coverage:
        state.coverage_gaps = live_coverage
    auth_context = _load_host_auth_context(
        client,
        engagement_id=str(config.engagement_id),
        target=state.target,
    )
    if auth_context:
        state.target_state = {
            **state.target_state,
            "auth_context": auth_context,
        }
    _seed_host_target_context(state, envelope)
    envelope_budget = (
        envelope.get("budget")
        if isinstance(envelope.get("budget"), Mapping)
        else {}
    )
    previous_budget = dict(state.budget)
    if envelope_budget:
        state.budget = _merge_host_target_envelope_budget(
            state.budget,
            envelope_budget,
        )
    _apply_host_target_turn_budget(state, fallback=max_turns)
    # Context-window capacity is a model/provider property. A stale 32K value
    # persisted by an older checkpoint must not keep overriding a now-valid 1M
    # context profile and force compaction every few turns. Preserve an explicit
    # larger operator limit, but never silently run below the derived watermark.
    state.budget["transcript_max_tokens"] = _effective_host_transcript_limit(
        state.budget.get("context_budget_tokens"),
        state.budget.get("transcript_max_tokens"),
    )
    if "engagement_uncached_remaining" in state.budget:
        state.budget["claim_uncached_baseline"] = (
            _non_negative_int(
                state.model_usage.get("uncached_prompt_tokens")
            )
            + _non_negative_int(state.model_usage.get("completion_tokens"))
        )
    # A runtime claim carries a node-scoped tool allowance (for example 8 for
    # one Stage-1 node).  The persistent target session owns its own lifetime
    # allowance (256); merging the claim value as-is made a comprehensive Host
    # session stop after eight calls.  Other claim-scoped budgets remain
    # authoritative.
    state.budget["max_tool_calls"] = _target_session_tool_limit(
        state.budget.get("max_tool_calls"),
        (envelope_budget or {}).get("max_tool_calls"),
    )
    reopen_host_settlement_after_budget_raise(state, previous_budget)
    cancellation = getattr(runtime, "_native_tool_cancellation", None)
    if not isinstance(cancellation, ExecutionCancellation):
        cancellation = ExecutionCancellation()

    prompt_assembler = HostTargetPromptAssembler(
        tools=_host_target_model_tools(tools)
    )
    effective_judge_provider = judge_provider or provider
    effective_judge_provider_meta = (
        dict(judge_provider_meta)
        if isinstance(judge_provider_meta, Mapping)
        else dict(provider_meta)
    )
    task_id = str(task.get("task_id") or "")
    task_path = (
        f"/engagements/{quote(str(config.engagement_id), safe='')}"
        f"/agent-runtime/tasks/{quote(task_id, safe='')}"
    )
    execution_id = str(envelope.get("execution_id") or "")
    lease_id, lease_holder_id, lease_ttl_seconds = _host_target_lease_context(
        task,
        config,
    )
    heartbeat_actor_id = str(getattr(config, "actor_id", "") or "embedded_agent_worker")
    model_call_count = 0
    previous_agent_prompt: str | None = None

    def prompt_provider(
        messages: tuple[dict[str, Any], ...],
        prompt_tools: tuple[dict[str, Any], ...],
    ) -> Mapping[str, Any]:
        nonlocal model_call_count, previous_agent_prompt
        model_call_count += 1
        diagnostic_messages = [dict(message) for message in messages]
        # The last message is the regenerated typed-state tail.  Comparing it
        # byte-for-byte would label every normal turn as a changed head even
        # though system/scope/history remained a stable provider-cache prefix.
        stable_messages = diagnostic_messages[:-1]
        prompt_diagnostics, previous_agent_prompt = _prompt_prefix_diagnostics(
            stable_messages,
            previous_agent_prompt,
            segments=prompt_segment_names(stable_messages),
            tools=[dict(tool) for tool in prompt_tools],
        )
        prompt_diagnostics["full_prompt_chars"] = len(
            json.dumps(diagnostic_messages, ensure_ascii=False, separators=(",", ":"))
        )
        prompt_diagnostics["tool_schema_chars"] = len(
            json.dumps(
                [dict(tool) for tool in prompt_tools],
                ensure_ascii=False,
                separators=(",", ":"),
            )
        )
        prompt_diagnostics["volatile_tail_messages"] = 1
        started = time.perf_counter()
        _record_target_model_call(
            client=client,
            config=config,
            task_path=task_path,
            execution_id=execution_id,
            turn_index=model_call_count,
            provider_meta=provider_meta,
            usage={},
            duration_ms=0,
            purpose="agent_turn",
            status="started",
            metadata={"prompt_prefix": prompt_diagnostics},
        )
        try:
            with _host_target_lease_heartbeat(
                client,
                task_path,
                lease_id=lease_id,
                holder_id=lease_holder_id,
                ttl_seconds=lease_ttl_seconds,
                actor_id=heartbeat_actor_id,
                turn_index=model_call_count,
                activity="model",
            ):
                chat_arguments: dict[str, Any] = {
                    "messages": list(messages),
                    "tools": [dict(tool) for tool in prompt_tools],
                    "temperature": float(provider_meta.get("temperature") or 0.2),
                }
                context_mode = ""
                if messages:
                    try:
                        context_tail = json.loads(
                            str(messages[-1].get("content") or "{}")
                        )
                        context_mode = str(
                            context_tail.get("work_mode") or ""
                        )
                    except (TypeError, ValueError):
                        context_mode = ""
                tool_free_output = context_mode in {
                    "settlement",
                    "contract_repair_no_tools",
                    "claim_submit_repair",
                } or not prompt_tools
                # JSON-only repair/settlement turns must not carry tool
                # schemas. ``tool_choice=none`` alone was insufficient on
                # DeepSeek: repair turns still generated long non-JSON content
                # and repeatedly hit the output ceiling. Tool-free output is
                # now literal, while prompt-prefix metrics record the actual
                # tools sent.
                actual_provider_tools = _provider_tools_for_mode(
                    prompt_tools,
                    tool_free_output=tool_free_output,
                    context_mode=context_mode,
                )
                chat_arguments["tools"] = actual_provider_tools
                prompt_diagnostics["actual_provider_tool_count"] = len(
                    actual_provider_tools
                )
                prompt_diagnostics["actual_provider_tool_schema_chars"] = len(
                    json.dumps(
                        actual_provider_tools,
                        ensure_ascii=False,
                        separators=(",", ":"),
                    )
                )
                prompt_diagnostics["actual_provider_tools_disabled"] = bool(
                    tool_free_output
                )
                # Native tool selection is authoritative for both target and
                # control actions. JSON mode is intentionally not combined with
                # tools because DeepSeek can return empty structured payloads
                # when both modes are requested together.
                chat_arguments["tool_choice"] = _provider_tool_choice(
                    context_mode,
                    actual_provider_tools,
                )
                prompt_diagnostics["provider_tool_choice"] = chat_arguments[
                    "tool_choice"
                ]
                try:
                    result = provider.chat(**chat_arguments)
                except Exception:
                    if chat_arguments["tool_choice"] != "required":
                        raise
                    # Some compatible gateways reject OpenAI's required-tool
                    # choice while still supporting tools. Retry once with auto;
                    # this call has not produced a response or executed a tool.
                    chat_arguments["tool_choice"] = "auto"
                    prompt_diagnostics["provider_tool_choice_fallback"] = True
                    result = provider.chat(**chat_arguments)
        except Exception as exc:
            _record_target_model_call(
                client=client,
                config=config,
                task_path=task_path,
                execution_id=execution_id,
                turn_index=model_call_count,
                provider_meta=provider_meta,
                usage={},
                duration_ms=round((time.perf_counter() - started) * 1000),
                purpose="agent_turn",
                status="failed",
                error_type=type(exc).__name__,
                error_message=str(exc),
                metadata={"prompt_prefix": prompt_diagnostics},
            )
            raise
        result = _canonical_provider_result(result)
        usage = _usage_with_estimated_cost(
            dict(getattr(result, "usage", {}) or {}),
            provider_meta,
        )
        _record_target_model_call(
            client=client,
            config=config,
            task_path=task_path,
            execution_id=execution_id,
            turn_index=model_call_count,
            provider_meta=provider_meta,
            usage=usage,
            duration_ms=round((time.perf_counter() - started) * 1000),
            purpose="agent_turn",
            status="completed",
            metadata={
                "prompt_prefix": prompt_diagnostics,
                "provider_response": _provider_response_diagnostics(result),
            },
        )
        decision = _normalize_decision_claim_aliases(
            _decision_from_provider_result(result)
        )
        decision["usage"] = usage
        return decision

    model_turn = HostTargetPromptModelAdapter(
        prompt_provider,
        assembler=prompt_assembler,
    )

    asset_id = str(
        (state.target_state or {}).get("asset_id")
        or (envelope.get("target") or {}).get("asset_id")
        or ""
    )
    gateway = ToolRuntimeCallableGateway(
        lambda tool_id, arguments: runtime._call_tool_runtime(tool_id, arguments),
        engagement_id=state.engagement_id,
        run_id=state.host_run_id,
        agent_role="host_pentest",
        worker_kind="host_target_agent",
        namespace=state.host_run_id,
        asset_id=asset_id,
        registry=runtime.registry,
        # tool_search/tool_detail deliberately expose registered capabilities
        # that are not resident function schemas.  Limiting execution to the
        # resident payload made an advertised tool fail as ``unknown_tool`` in
        # r54.  The gateway still resolves every id through the registry and
        # validates its schema and scope before execution.
        known_tool_ids=None,
    )
    session_cache: tuple[dict[str, Any], ...] = ()
    session_cache_at = 0.0

    def refresh_browser_sessions(*, force: bool = False) -> tuple[dict[str, Any], ...]:
        nonlocal session_cache, session_cache_at
        now = time.monotonic()
        if not force and session_cache_at and now - session_cache_at < 2.0:
            return session_cache
        session_cache = _load_host_browser_sessions(
            client,
            engagement_id=state.engagement_id,
            target=state.target,
        )
        session_cache_at = now
        return session_cache

    def prepare_tool_call(
        raw_call: Mapping[str, Any],
        current: HostTargetLoopState,
    ) -> Mapping[str, Any]:
        """Attach the newest recorded target session before network execution.

        A session established mid-run must be visible to the next target-bound
        tool call. Sessions were read only once before the target loop started,
        so a newly recorded login was absent from later calls. Refresh at the
        call boundary and update the safe model-facing auth context at the same
        time.
        """

        call = dict(raw_call)
        tool_id = str(call.get("tool_id") or "").strip()
        arguments = call.get("arguments")
        if not isinstance(arguments, Mapping):
            return call
        nested = False
        effective_tool_id = tool_id
        effective_arguments = dict(arguments)
        if tool_id == "tool_call":
            try:
                nested_tool_id, nested_arguments, _reason = (
                    normalize_dynamic_tool_call_arguments(dict(arguments))
                )
            except (TypeError, ValueError):
                return call
            if nested_tool_id:
                nested = True
                effective_tool_id = nested_tool_id
                effective_arguments = nested_arguments
        if arguments_request_explicit_anonymous(effective_arguments):
            # Explicit anonymous/none is an evidence-bearing request contract:
            # auto-attaching a saved login would silently turn pre-auth proof
            # into a credentialed observation and leave disclosure claims in a
            # repair loop even though the target already returned the bytes.
            return call
        target = _tool_target_from_arguments(effective_arguments)
        if not target:
            return call
        try:
            schema = runtime.registry.parameters_schema(effective_tool_id)
        except Exception:  # noqa: BLE001 - unknown tools fail in the gateway.
            schema = {}
        properties = (
            schema.get("properties")
            if isinstance(schema, Mapping)
            else {}
        )
        if not isinstance(properties, Mapping):
            return call
        supports_cookie = "cookie" in properties
        supports_cookie_jar = bool(
            {"load_cookie_jar_path", "cookie_jar_path"} & set(properties)
        )
        supports_headers = "headers" in properties
        nested_http_arguments = any(
            isinstance(effective_arguments.get(stage), Mapping)
            for stage in (
                "baseline",
                "change",
                "post_change_readback",
                "rollback",
                "readback",
            )
        )
        if (
            not supports_cookie
            and not supports_cookie_jar
            and not supports_headers
            and not nested_http_arguments
        ):
            return call
        sessions = refresh_browser_sessions()
        if sessions:
            existing_auth = (
                current.target_state.get("auth_context")
                if isinstance(current.target_state, Mapping)
                else {}
            )
            current.target_state = {
                **current.target_state,
                "auth_context": _auth_context_with_sessions(
                    existing_auth if isinstance(existing_auth, Mapping) else {},
                    sessions,
                    state.target,
                ),
            }
        cookie_header, session_id = _browser_session_cookie_for_target(
            sessions,
            target,
        )
        if not cookie_header:
            return call
        if supports_cookie_jar:
            explicit_load_jar = str(
                effective_arguments.get("load_cookie_jar_path") or ""
            ).strip()
            explicit_cookie_jar = str(
                effective_arguments.get("cookie_jar_path") or ""
            ).strip()
            if explicit_load_jar or explicit_cookie_jar:
                return call
            try:
                cookie_jar_path = _write_host_browser_cookie_jar(
                    host_run_id=current.host_run_id,
                    session_id=session_id,
                    cookie_header=cookie_header,
                )
            except OSError:
                return call
            effective_arguments["load_cookie_jar_path"] = str(cookie_jar_path)
        elif supports_cookie:
            headers = effective_arguments.get("headers")
            has_cookie_header = any(
                str(key).lower() == "cookie"
                for key in (headers.keys() if isinstance(headers, Mapping) else ())
            )
            explicit_cookie = str(effective_arguments.get("cookie") or "").strip()
            if not has_cookie_header and not explicit_cookie:
                effective_arguments["cookie"] = cookie_header
        if supports_headers or nested_http_arguments:
            effective_arguments = _attach_cookie_header(
                effective_arguments,
                cookie_header,
            )
            effective_arguments = _attach_browser_effect_probe_cookie_jar(
                effective_arguments,
                cookie_header=cookie_header,
                session_id=session_id,
                host_run_id=current.host_run_id,
            )
        call["arguments"] = (
            {
                **dict(arguments),
                "arguments": effective_arguments,
            }
            if nested
            else effective_arguments
        )
        call["attached_browser_session_id"] = session_id
        return call

    tool_adapter = HostToolGatewayAdapter(
        gateway,
        cancellation=cancellation,
        parallel_safe=lambda call: _parallel_safe_tool(runtime.registry, call),
        prepare_call=prepare_tool_call,
    )

    def execute_tools(
        calls: tuple[dict[str, Any], ...],
        current: HostTargetLoopState,
    ) -> tuple[dict[str, Any], ...]:
        # Turn bytes the tools already returned into durable attack-surface
        # facts.  This is intentionally deterministic: remembering every link,
        # route and form field is bookkeeping, not a model judgement, and
        # leaving it to prompt compliance made authenticated modules disappear
        # from the coverage ledger on r36.
        with _host_target_lease_heartbeat(
            client,
            task_path,
            lease_id=lease_id,
            holder_id=lease_holder_id,
            ttl_seconds=lease_ttl_seconds,
            actor_id=heartbeat_actor_id,
            turn_index=max(1, current.turn_index),
            activity="tools",
        ):
            results = tuple(
                attach_surface_observations(
                    result,
                    target=current.target,
                    read_bytes=lambda uri: _read_evidence_bytes(
                        runtime,
                        uri,
                        max_bytes=MAX_ARTIFACT_BYTES,
                    ),
                )
                for result in tool_adapter(calls, current)
            )
        if any(
            str(result.get("tool_id") or "") == "web_login_form"
            and str(result.get("status") or "") in {"success", "completed"}
            for result in results
        ):
            sessions = refresh_browser_sessions(force=True)
            existing_auth = (
                current.target_state.get("auth_context")
                if isinstance(current.target_state, Mapping)
                else {}
            )
            current.target_state = {
                **current.target_state,
                "auth_context": _auth_context_with_sessions(
                    existing_auth if isinstance(existing_auth, Mapping) else {},
                    sessions,
                    state.target,
                ),
            }
        return results

    def judge_provider(
        claims: tuple[dict[str, Any], ...],
        current: HostTargetLoopState,
    ) -> dict[str, Any]:
        usage_total: dict[str, int | float] = {}
        verdicts: list[dict[str, Any]] = []
        # A single all-claims Judge response hit 8192 completion tokens on r32
        # and was truncated before its verdict array closed. Judge at most two
        # claims per call: this preserves a small recoverable output contract
        # while reducing sparse-call cache loss from one-claim judging.
        for claim_batch in _claim_judge_batches(claims):
            base_messages = _judge_messages(
                claim_batch,
                current,
                read_bytes=lambda uri: _read_evidence_bytes(runtime, uri),
            )
            stable_prefix_payload = json.dumps(
                list(base_messages[:-1]),
                ensure_ascii=False,
                sort_keys=True,
            ).encode("utf-8")
            stable_prefix_sha = hashlib.sha256(
                stable_prefix_payload
            ).hexdigest()
            messages = list(base_messages)
            for attempt in range(_CLAIM_JUDGE_MAX_ATTEMPTS):
                request_hashes = _judge_message_hashes(messages)
                previous_hashes = current.budget.get(
                    "judge_last_request_message_hashes"
                )
                previous_hashes = (
                    [str(item) for item in previous_hashes]
                    if isinstance(previous_hashes, list)
                    else []
                )
                judge_metadata = {
                    "claim_batch_size": len(claim_batch),
                    "judge_stable_prefix_sha": stable_prefix_sha,
                    "judge_prefix_has_previous": bool(previous_hashes),
                    "judge_request_append_only": (
                        not previous_hashes
                        or request_hashes[: len(previous_hashes)]
                        == previous_hashes
                    ),
                }
                started = time.perf_counter()
                with _host_target_lease_heartbeat(
                    client,
                    task_path,
                    lease_id=lease_id,
                    holder_id=lease_holder_id,
                    ttl_seconds=lease_ttl_seconds,
                    actor_id=heartbeat_actor_id,
                    turn_index=max(1, current.turn_index),
                    activity="judge",
                ):
                    judge_arguments: dict[str, Any] = {
                        "messages": messages,
                        "tools": None,
                        "temperature": 0.0,
                        "tool_choice": "none",
                    }
                    if bool(
                        getattr(effective_judge_provider, "supports_json_object", False)
                    ):
                        # The Judge has no tools and must return one JSON verdict
                        # object. Use provider-native JSON mode instead of relying
                        # on prose following a schema instruction.
                        judge_arguments["response_format"] = {"type": "json_object"}
                    result = effective_judge_provider.chat(**judge_arguments)
                usage = _usage_with_estimated_cost(
                    dict(getattr(result, "usage", {}) or {}),
                    effective_judge_provider_meta,
                )
                for key, value in usage.items():
                    if isinstance(value, int | float) and not isinstance(value, bool):
                        usage_total[key] = round(
                            float(usage_total.get(key, 0)) + float(value),
                            6 if key == "cost_usd" else 0,
                        )
                _record_target_model_call(
                    client=client,
                    config=config,
                    task_path=task_path,
                    execution_id=execution_id,
                    turn_index=max(1, current.turn_index),
                    provider_meta=effective_judge_provider_meta,
                    usage=usage,
                    duration_ms=round((time.perf_counter() - started) * 1000),
                    purpose="claim_judge",
                    metadata=judge_metadata,
                )
                content = getattr(
                    getattr(result, "message", None),
                    "get",
                    lambda *_: "",
                )("content", "")
                rows, issues = _claim_judge_rows_from_content(
                    str(content or ""),
                    claim_batch,
                )
                if not issues:
                    verdicts.extend(rows)
                    _record_judge_conversation_turn(
                        current,
                        base_messages,
                        str(content or ""),
                        completed_request_hashes=request_hashes,
                    )
                    break
                if attempt + 1 < _CLAIM_JUDGE_MAX_ATTEMPTS:
                    messages = [
                        *base_messages,
                        {"role": "assistant", "content": str(content or "")},
                        {
                            "role": "user",
                            "content": json.dumps(
                                {
                                    "kind": "claim_judge_contract_correction",
                                    "issues": list(issues),
                                    "required": {
                                        "every_claim": "exactly one verdict",
                                        "output": "one JSON object with a verdicts array",
                                        "accepted_evidence_shape": [
                                            *EVIDENCE_SHAPE_NAMES,
                                            CUSTOM_SHAPE_PLACEHOLDER,
                                        ],
                                        "accepted_exposure_classes": (
                                            "include a non-empty sensitivity_basis"
                                        ),
                                        "accepted_reason": "non-empty",
                                    },
                                    "instruction": (
                                        "Return the corrected JSON now. Correct only the "
                                        "structured fields. Do not change a verdict unless "
                                        "the issue requires a different status."
                                    ),
                                },
                                ensure_ascii=False,
                                sort_keys=True,
                            ),
                        },
                    ]
                    continue
                # A malformed Judge response is a failure of this one
                # verification pass, not a reason to discard validated claims
                # for every other obligation and kill the whole target session.
                # Keep the claim open with a retryable, non-accepting verdict;
                # the proving Agent can attach better evidence or resubmit.
                verdicts.extend(
                    _recover_independent_claim_judge_rows(
                        rows,
                        claim_batch,
                        issues,
                    )
                )
        return {
            "verdicts": verdicts,
            "usage": usage_total,
            "budget_updates": {
                key: current.budget.get(key)
                for key in (
                    "judge_cache_head_messages",
                    "judge_cache_head_message_count",
                    "judge_conversation",
                )
                if key in current.budget
            },
        }

    judge = build_control_plane_claim_judge(
        judge_provider,
        read_bytes=lambda uri: _read_evidence_bytes(runtime, uri),
    )

    def verify_claims(
        claims: tuple[dict[str, Any], ...],
        current: HostTargetLoopState,
    ) -> dict[str, Any]:
        verdicts = _enforce_coverage_claim_truth(
            judge(claims, current),
            claims,
            current,
        )
        return {
            "verdicts": verdicts,
            "usage": dict(judge.last_model_usage),
        }

    def checkpoint(current: HostTargetLoopState, node_id: str) -> None:
        client.post_json(
            checkpoint_path,
            {
                "node_id": node_id,
                "state": current.model_dump(mode="json"),
            },
        )

    maintenance_samples: list[dict[str, int | bool | str]] = []

    def maintain_memory(_current: HostTargetLoopState) -> None:
        before = process_memory_snapshot()
        after = release_process_memory()
        maintenance_samples.append(
            {
                "turn_index": int(_current.turn_index),
                "rss_before_bytes": int(before.get("rss_bytes") or 0),
                "rss_after_bytes": int(after.get("rss_bytes") or 0),
                "peak_rss_bytes": int(after.get("peak_rss_bytes") or 0),
                "malloc_trimmed": bool(after.get("malloc_trimmed")),
            }
        )

    runner = HostTargetLoopRunner(
        model_turn=model_turn,
        execute_tools=execute_tools,
        verify_claims=verify_claims,
        max_turns=_session_turn_limit(state, fallback=max_turns),
        # Settlement is a bounded closeout, not a second proof phase. Eight
        # turns were insufficient in R181/R182 when the final ledger still had
        # roughly thirty independently reviewable debts; both runs used every
        # settlement turn while the model was still producing useful triage.
        # Sixteen remains bounded but leaves room for claim batches, grouped
        # record_state dispositions and a final truthful finish.
        max_settlement_turns=16,
        checkpoint=checkpoint,
        cancellation=cancellation,
        maintenance_callback=maintain_memory,
    )
    result: HostTargetLoopResult | None = None
    try:
        result = runner.run(state)
        return result
    finally:
        final_memory = release_process_memory()
        if result is not None:
            result.state.context_metrics.append(
                {
                    "kind": "host_process_memory",
                    "periodic_samples": list(maintenance_samples[-8:]),
                    "final_rss_bytes": int(
                        final_memory.get("rss_bytes") or 0
                    ),
                    "final_peak_rss_bytes": int(
                        final_memory.get("peak_rss_bytes") or 0
                    ),
                    "malloc_trimmed": bool(
                        final_memory.get("malloc_trimmed")
                    ),
                }
            )


def _record_target_model_call(
    *,
    client: Any,
    config: Any,
    task_path: str,
    execution_id: str,
    turn_index: int,
    provider_meta: Mapping[str, Any],
    usage: Mapping[str, Any],
    duration_ms: int,
    purpose: str,
    status: str = "completed",
    failure_stage: str = "",
    error_type: str = "",
    error_message: str = "",
    metadata: Mapping[str, Any] | None = None,
) -> None:
    """Record target-loop and Judge calls in the shared usage ledger."""

    try:
        client.post_json(
            f"{task_path}/model-call:record",
            {
                "actor_id": config.actor_id,
                "execution_id": execution_id,
                "turn_index": max(1, int(turn_index)),
                "status": status,
                "provider": str(provider_meta.get("provider") or ""),
                "model": str(provider_meta.get("model") or ""),
                "route": str(provider_meta.get("selected_route") or ""),
                "duration_ms": max(0, int(duration_ms)),
                "cache_status": _cache_status(usage),
                "usage": {
                    str(key): int(value)
                    for key, value in usage.items()
                    if isinstance(value, int) and not isinstance(value, bool)
                },
                "failure_stage": failure_stage,
                "error_type": error_type,
                "error_message": error_message[:1200],
                "summary": {
                    "started": "Host target Agent turn started.",
                    "failed": "Host target Agent turn failed.",
                    "completed": (
                        "Host target Agent turn completed."
                        if purpose == "agent_turn"
                        else "Independent claim Judge call completed."
                    ),
                }.get(status, "Host target model call updated."),
                "metadata": {
                    "role": str(provider_meta.get("role") or ""),
                    "backend": str(
                        provider_meta.get("resolved_backend")
                        or provider_meta.get("backend")
                        or ""
                    ),
                    "purpose": purpose,
                    **dict(metadata or {}),
                },
            },
        )
    except Exception:  # noqa: BLE001 - observability must not kill the loop.
        return


def _cache_status(usage: Mapping[str, Any]) -> str:
    prompt = int(usage.get("prompt_tokens") or usage.get("input_tokens") or 0)
    cached = int(
        usage.get("cached_prompt_tokens")
        or usage.get("cached_input_tokens")
        or usage.get("prompt_cache_hit_tokens")
        or 0
    )
    if prompt <= 0:
        return "unknown"
    return "hit" if cached > 0 else "miss"


def _usage_with_estimated_cost(
    usage: Mapping[str, Any],
    provider_meta: Mapping[str, Any],
) -> dict[str, Any]:
    """Make per-session cost a live reading, not a report-only recomputation."""

    result = dict(usage)
    if float(result.get("cost_usd") or 0.0) > 0:
        return result
    prompt = _non_negative_int(
        result.get("prompt_tokens") or result.get("input_tokens")
    )
    completion = _non_negative_int(
        result.get("completion_tokens") or result.get("output_tokens")
    )
    cached = _non_negative_int(
        result.get("cached_prompt_tokens")
        or result.get("cached_input_tokens")
        or result.get("prompt_cache_hit_tokens")
    )
    result["cost_usd"] = estimate_llm_cost(
        str(provider_meta.get("provider") or ""),
        str(provider_meta.get("model") or ""),
        prompt,
        completion,
        cached_tokens=cached,
        timestamp=datetime.now(UTC),
    )
    return result


def _load_host_auth_context(
    client: Any,
    *,
    engagement_id: str,
    target: str,
) -> dict[str, Any]:
    """Expose safe authentication handles, never cookie or password bytes."""

    origin = urlparse(str(target or "")).netloc.lower()
    result: dict[str, Any] = {
        "auto_attached_to_web_tools": True,
        "target_origin": origin,
        "identities": [],
        "sessions": [],
    }
    engagement = quote(engagement_id, safe="")
    try:
        payload = client.get_json(f"/engagements/{engagement}/test-identities")
    except Exception:  # noqa: BLE001 - auth context is an optimization, not a gate.
        payload = {}
    identities = payload.get("identities") if isinstance(payload, Mapping) else ()
    for row in identities if isinstance(identities, Sequence) else ():
        if not isinstance(row, Mapping):
            continue
        identity_target = str(row.get("target") or "")
        if origin and urlparse(identity_target).netloc.lower() not in {"", origin}:
            continue
        result["identities"].append(
            {
                "identity_id": str(row.get("identity_id") or ""),
                "label": str(row.get("label") or ""),
                "username": str(row.get("username") or ""),
                "target": identity_target,
                "kind": str(row.get("kind") or ""),
                "status": str(row.get("status") or ""),
                "has_secret": bool(row.get("has_secret")),
            }
        )
    sessions = _load_host_browser_sessions(
        client,
        engagement_id=engagement_id,
        target=target,
    )
    result["sessions"] = [
        _safe_browser_session(row)
        for row in sessions
    ]
    result["usable_session_count"] = sum(
        1 for row in result["sessions"] if row.get("usable")
    )
    result["authenticated_session_count"] = sum(
        1 for row in result["sessions"] if row.get("authenticated")
    )
    result["fresh_authenticated_session_count"] = sum(
        1 for row in result["sessions"] if row.get("authenticated_reusable")
    )
    return result


def _load_host_browser_sessions(
    client: Any,
    *,
    engagement_id: str,
    target: str,
) -> tuple[dict[str, Any], ...]:
    """Load fresh recorded sessions for this target origin.

    The raw cookie values stay inside the worker process and are used only for
    automatic tool attachment.  The model-facing auth context contains names,
    handles and usability, never secret bytes.
    """

    origin = urlparse(str(target or "")).netloc.lower()
    engagement = quote(engagement_id, safe="")
    try:
        payload = client.get_json(f"/engagements/{engagement}/browser-sessions")
    except Exception:  # noqa: BLE001 - auth context is an optimization, not a gate.
        return ()
    sessions = payload.get("sessions") if isinstance(payload, Mapping) else ()
    rows: list[dict[str, Any]] = []
    for row in sessions if isinstance(sessions, Sequence) else ():
        if not isinstance(row, Mapping):
            continue
        session_target = str(row.get("target") or "")
        if origin and urlparse(session_target).netloc.lower() != origin:
            continue
        rows.append(dict(row))
    return tuple(rows)


def _safe_browser_session(row: Mapping[str, Any]) -> dict[str, Any]:
    cookies = row.get("cookies")
    challenge_kind = str(row.get("challenge_kind") or "none")
    solved = bool(row.get("challenge_solved"))
    authenticated = bool(row.get("authenticated"))
    fresh = authenticated_session_is_fresh(row)
    return {
        "session_id": str(row.get("session_id") or ""),
        "target": str(row.get("target") or ""),
        "source": str(row.get("source") or ""),
        "challenge_kind": challenge_kind,
        "challenge_solved": solved,
        "authenticated": authenticated,
        "fresh": fresh,
        "authenticated_reusable": authenticated and fresh,
        "cookie_names": sorted(str(name) for name in cookies)
        if isinstance(cookies, Mapping)
        else [],
        "usable": bool(cookies)
        and (challenge_kind in {"", "none"} or solved),
        "created_by": str(row.get("created_by") or ""),
        "last_verified_at": str(row.get("last_verified_at") or ""),
    }


def _browser_session_cookie_for_target(
    sessions: Sequence[Mapping[str, Any]],
    target: str,
) -> tuple[str, str]:
    origin = urlparse(str(target or "")).netloc.lower()
    if not origin:
        return "", ""
    candidates: list[tuple[bool, bool, bool, str, str, str]] = []
    for session in sessions:
        cookies = session.get("cookies")
        if not isinstance(cookies, Mapping) or not cookies:
            continue
        session_origin = urlparse(str(session.get("target") or "")).netloc.lower()
        if session_origin != origin:
            continue
        challenge_kind = str(session.get("challenge_kind") or "none").strip().lower()
        if challenge_kind not in {"", "none"} and not bool(
            session.get("challenge_solved")
        ):
            continue
        candidates.append(
            (
                authenticated_session_is_fresh(session),
                bool(session.get("authenticated")),
                bool(session.get("challenge_solved")),
                str(session.get("created_at") or ""),
                str(session.get("session_id") or ""),
                "; ".join(
                    f"{name}={value}" for name, value in cookies.items()
                ),
            )
        )
    if not candidates:
        return "", ""
    _fresh, _authenticated, _solved, _created_at, session_id, cookie_header = max(candidates)
    return cookie_header, session_id


def _tool_target_from_arguments(arguments: Mapping[str, Any]) -> str:
    for key in ("url", "target", "url_template", "csrf_url"):
        value = str(arguments.get(key) or "").strip()
        if value:
            return value
    values = arguments.get("urls_or_hosts")
    if isinstance(values, Sequence) and not isinstance(values, (str, bytes)):
        return str(next((item for item in values if str(item).strip()), ""))
    for stage in ("change", "post_change_readback", "rollback", "readback"):
        nested = arguments.get(stage)
        if isinstance(nested, Mapping):
            target = _tool_target_from_arguments(nested)
            if target:
                return target
    return ""


def _attach_cookie_header(arguments: Mapping[str, Any], cookie_header: str) -> dict[str, Any]:
    """Attach one recorded session to direct and nested HTTP request objects."""

    updated = dict(arguments)
    request_objects: list[dict[str, Any]] = [updated]
    for stage in (
        "baseline",
        "change",
        "post_change_readback",
        "rollback",
        "readback",
    ):
        request = updated.get(stage)
        if not isinstance(request, Mapping):
            continue
        nested = dict(request)
        updated[stage] = nested
        request_objects.append(nested)
    for request in request_objects:
        headers = request.get("headers")
        header_map = dict(headers) if isinstance(headers, Mapping) else {}
        if any(str(key).lower() == "cookie" for key in header_map):
            continue
        if str(request.get("cookie") or "").strip():
            continue
        request["headers"] = {**header_map, "Cookie": cookie_header}
    return updated


def _attach_browser_effect_probe_cookie_jar(
    arguments: Mapping[str, Any],
    *,
    cookie_header: str,
    session_id: str,
    host_run_id: str,
) -> dict[str, Any]:
    """Bind a nested browser effect probe to the same recorded session."""

    updated = dict(arguments)
    effect_probe = updated.get("effect_probe")
    if not isinstance(effect_probe, Mapping):
        return updated
    probe_arguments = (
        dict(effect_probe.get("arguments"))
        if isinstance(effect_probe.get("arguments"), Mapping)
        else {}
    )
    if (
        str(effect_probe.get("tool_id") or "").strip() != "browser_verify"
        or not str(probe_arguments.get("url") or probe_arguments.get("target") or "").strip()
        or str(probe_arguments.get("load_cookie_jar_path") or "").strip()
    ):
        return updated
    try:
        jar_path = _write_host_browser_cookie_jar(
            host_run_id=host_run_id,
            session_id=session_id,
            cookie_header=cookie_header,
        )
    except OSError:
        return updated
    probe_arguments["load_cookie_jar_path"] = str(jar_path)
    updated["effect_probe"] = {
        **dict(effect_probe),
        "arguments": probe_arguments,
    }
    return updated


def _safe_artifact_component(value: str, *, fallback: str) -> str:
    cleaned = "".join(
        ch if ch.isalnum() or ch in "._-" else "_"
        for ch in str(value or "")
    ).strip("._-")
    return cleaned[:96] or fallback


def _write_host_browser_cookie_jar(
    *,
    host_run_id: str,
    session_id: str,
    cookie_header: str,
) -> Path:
    """Materialize a recorded session for browser tools without exposing it.

    ``browser_verify`` and challenge tools accept a cookie-jar path rather than
    a Cookie header.  The jar is Agent-owned, narrowly scoped to the Host run
    and target session, and written atomically with owner-only permissions.
    Raw cookie values never enter the prompt or task metadata.
    """

    cookies = {
        name.strip(): value.strip()
        for item in str(cookie_header or "").split(";")
        if "=" in item
        for name, value in (item.split("=", 1),)
        if name.strip() and value.strip()
    }
    if not cookies:
        raise OSError("browser session has no replayable cookies")
    run_component = _safe_artifact_component(host_run_id, fallback="host-run")
    session_component = _safe_artifact_component(session_id, fallback="session")
    jar_path = (
        Path.cwd()
        / "artifacts"
        / "runs"
        / f"host-{run_component}"
        / "browser-sessions"
        / f"{session_component}.json"
    )
    jar_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = jar_path.with_suffix(f"{jar_path.suffix}.tmp")
    temporary.write_text(
        json.dumps({"map": cookies}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    try:
        temporary.chmod(0o600)
    except OSError:
        pass
    temporary.replace(jar_path)
    try:
        jar_path.chmod(0o600)
    except OSError:
        pass
    return jar_path


def _auth_context_with_sessions(
    current: Mapping[str, Any],
    sessions: Sequence[Mapping[str, Any]],
    target: str,
) -> dict[str, Any]:
    identities = current.get("identities")
    safe_sessions = [_safe_browser_session(row) for row in sessions]
    return {
        "auto_attached_to_web_tools": True,
        "target_origin": urlparse(str(target or "")).netloc.lower(),
        "identities": list(identities) if isinstance(identities, Sequence) else [],
        "sessions": safe_sessions,
        "usable_session_count": sum(1 for row in safe_sessions if row.get("usable")),
        "authenticated_session_count": sum(
            1 for row in safe_sessions if row.get("authenticated")
        ),
        "fresh_authenticated_session_count": sum(
            1 for row in safe_sessions if row.get("authenticated_reusable")
        ),
    }


def _non_negative_int(value: Any) -> int:
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError):
        return 0


def _target_session_tool_limit(*values: Any) -> int:
    """Keep the lifetime target-session allowance above node-level claims."""

    return max(
        _HOST_TARGET_SESSION_MIN_TOOL_CALLS,
        *(_non_negative_int(value) for value in values),
    )


def _session_turn_limit(
    state: HostTargetLoopState,
    *,
    fallback: int,
) -> int:
    """Use the target session's budget, not one claim's generic model-turn cap."""

    try:
        declared = int(state.budget.get("max_turns") or 0)
    except (TypeError, ValueError):
        declared = 0
    return max(1, declared or int(fallback))


def _host_transcript_token_limit(context_budget: Any) -> int:
    """Derive an efficient working-set watermark below the provider maximum.

    Provider capacity is a safety ceiling, not a desirable execution budget.
    R117 confirmed that a 96K transcript watermark rewrote the cacheable prefix
    three times and reduced the measured hit to 83.54%, while append-only replay
    predicted 95.83%. The transcript is an append log; prompt size is controlled
    by reading from the typed workboard instead of periodically rewriting that
    log. Keep bounded runway so compaction remains exceptional.
    """

    budget = _non_negative_int(context_budget)
    if budget <= 0:
        # Role profiles publish a concrete context budget in production. This is
        # only a safe fallback for old checkpoints.
        return 320_000
    # Reserve headroom for the system/scope prefix, resident tool schemas, the
    # dynamic state tail, output tokens and provider safety margin. Then cap the
    # append-only transcript independently: the typed workboard already carries
    # durable target, hypothesis, evidence and debt facts, so allowing hundreds
    # of historical messages is pure context and cache cost.
    reserve = min(
        max(32_000, int(budget * 0.12)),
        max(8_000, budget // 3),
    )
    provider_limit = max(8_000, budget - reserve)
    # R117 showed that 96K caused three cache-prefix rewrites. R118's measured
    # 320K ceiling produced 90.5% cache reuse with zero compactions, while the
    # later 126.7K experiment regressed cache reuse to 80.8%. Keep the
    # cache-safe runway. Prompt size must be reduced by the typed workboard and
    # ProofPacket projection, not by repeatedly rewriting historical transcript.
    working_set_limit = min(
        320_000,
        max(48_000, int(provider_limit * 0.40)),
    )
    if budget >= 900_000:
        # Product invariant: a large provider window must not be converted into
        # a small transcript watermark. R117/R119 both regressed when this
        # value was reduced; the typed workboard is the supported place to make
        # the prompt smaller.
        working_set_limit = max(316_800, working_set_limit)
    return max(8_000, min(provider_limit, working_set_limit))


def _effective_host_transcript_limit(
    context_budget: Any,
    configured_limit: Any,
) -> int:
    """Keep the transcript watermark aligned with the active context profile."""

    # The active role profile is authoritative. A stale checkpoint can carry a
    # dramatically smaller value (R92 retained 32K after the profile moved to
    # 900K); a later profile reduction must also take effect rather than being
    # masked by an old larger value.
    if _non_negative_int(context_budget) > 0:
        return _host_transcript_token_limit(context_budget)
    configured = _non_negative_int(configured_limit)
    return configured or 320_000


def _content_tool_call_rows(value: Any) -> list[dict[str, Any]]:
    """Normalize common text-protocol tool-call envelopes.

    DeepSeek occasionally emits a valid JSON decision whose ``tool_calls`` live
    in message content while the provider-level ``tool_calls`` tuple is empty.
    Treating that as "no tool call" forced three repair turns and replayed the
    same stale decision.  Only mappings that carry a callable identity are
    accepted; schema-like or prose-only entries remain ordinary content.
    """

    if isinstance(value, str):
        parsed = _parse_json_value(value)
        if parsed is None:
            return []
        return _content_tool_call_rows(parsed)
    if isinstance(value, Mapping):
        rows: list[dict[str, Any]] = []
        nested = value.get("tool_calls")
        if nested is not None and nested is not value:
            rows.extend(_content_tool_call_rows(nested))
        if rows:
            return rows
        function = value.get("function")
        identity = (
            value.get("tool_id")
            or value.get("name")
            or value.get("tool")
            or (function.get("name") if isinstance(function, Mapping) else "")
        )
        has_arguments = any(
            key in value for key in ("arguments", "input", "parameters")
        ) or isinstance(function, Mapping)
        if str(identity or "").strip() and has_arguments:
            return [dict(value)]
        return []
    if isinstance(value, (list, tuple)):
        rows: list[dict[str, Any]] = []
        for item in value:
            rows.extend(_content_tool_call_rows(item))
        return rows
    return []


def _decision_tool_call_rows(decision: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Return text-protocol action calls from a parsed model decision."""

    for key in (
        "tool_calls",
        "tool_invocations",
        "actions",
        "calls",
        "function_call",
    ):
        rows = _content_tool_call_rows(decision.get(key))
        if rows:
            return rows
    # A bare text-protocol function call is still unambiguous when it carries
    # both an identity and arguments.
    return _content_tool_call_rows(decision)


def _provider_message_text(content: Any) -> str:
    """Flatten common chat-message content block shapes without losing JSON."""

    if isinstance(content, str):
        return content
    if isinstance(content, Mapping):
        for key in ("text", "content", "output_text"):
            value = content.get(key)
            if isinstance(value, str):
                return value
            if isinstance(value, (list, tuple, Mapping)):
                flattened = _provider_message_text(value)
                if flattened:
                    return flattened
        return ""
    if isinstance(content, (list, tuple)):
        return "\n".join(
            text
            for item in content
            if (text := _provider_message_text(item))
        )
    return str(content or "")


@dataclass(frozen=True)
class _CanonicalProviderResult:
    """Immutable, side-effect-free provider response consumed by Host code."""

    raw: dict[str, Any]
    message: dict[str, Any]
    tool_calls: tuple[dict[str, Any], ...]
    usage: dict[str, Any]


def _canonical_provider_result(result: Any) -> _CanonicalProviderResult:
    """Normalize a compatible provider result exactly once and idempotently."""

    if isinstance(result, _CanonicalProviderResult):
        return result
    raw_value = getattr(result, "raw", {})
    raw = dict(raw_value) if isinstance(raw_value, Mapping) else {}
    message_value = getattr(result, "message", {})
    message = dict(message_value) if isinstance(message_value, Mapping) else {}
    tool_calls = _provider_message_tool_calls(message)
    if not tool_calls:
        compatible_calls = getattr(result, "tool_calls", ()) or ()
        if isinstance(compatible_calls, (list, tuple)):
            tool_calls = tuple(
                dict(row) for row in compatible_calls if isinstance(row, Mapping)
            )
        elif hasattr(compatible_calls, "__iter__") and not isinstance(
            compatible_calls, (str, bytes)
        ):
            # A provider adapter may expose a one-shot compatibility iterator.
            # Consume it here exactly once and replace it with an immutable tuple.
            # PEP 479 can surface an internal StopIteration as RuntimeError, so
            # convert that implementation detail into a stable contract error.
            try:
                compatible_calls = tuple(compatible_calls)
            except (StopIteration, RuntimeError) as exc:
                raise ValueError("provider_tool_calls_iterator_exhausted") from exc
            tool_calls = tuple(
                dict(row) for row in compatible_calls if isinstance(row, Mapping)
            )
    if tool_calls:
        message["tool_calls"] = [dict(row) for row in tool_calls]
    usage_value = getattr(result, "usage", {})
    usage = dict(usage_value) if isinstance(usage_value, Mapping) else {}
    return _CanonicalProviderResult(
        raw=raw,
        message=message,
        tool_calls=tool_calls,
        usage=usage,
    )


def _provider_message_tool_calls(message: Any) -> tuple[dict[str, Any], ...]:
    """Return the response's authoritative message tool-call list once.

    Some provider adapters expose ``result.tool_calls`` through an iterator-like
    compatibility property. Reading that property in both diagnostics and
    decision normalization can exhaust it and turn an internal StopIteration
    into PEP 479's ``RuntimeError: generator raised StopIteration``. The
    normalized chat message already contains the stable list, so prefer it and
    never consume a one-shot provider iterator a second time.
    """

    if not isinstance(message, Mapping):
        return ()
    value = message.get("tool_calls")
    if isinstance(value, Mapping):
        value = (value,)
    if not isinstance(value, (list, tuple)):
        return ()
    return tuple(dict(row) for row in value if isinstance(row, Mapping))


def _provider_tools_for_mode(
    tools: tuple[dict[str, Any], ...] | list[dict[str, Any]],
    *,
    tool_free_output: bool,
    context_mode: str = "",
) -> list[dict[str, Any]]:
    """Return the literal tool schema list sent to the provider."""

    if tool_free_output:
        # Target tools are frozen, but control actions still benefit from a
        # provider-native schema. Free-form JSON at settlement repeatedly
        # produced empty claim arrays even while the model claimed otherwise.
        controls = _HOST_TARGET_CONTROL_TOOLS
        if context_mode in {"settlement", "claim_submit_repair"}:
            control_subset: list[dict[str, Any]] = []
            for tool in controls:
                name = str(tool.get("function", {}).get("name") or "")
                allowed_names = (
                    {"submit_claims", "finish"}
                    if context_mode == "settlement"
                    else {"submit_claims"}
                )
                if name not in allowed_names:
                    continue
                copied = copy.deepcopy(tool)
                if name == "submit_claims":
                    claims_schema = copied["function"]["parameters"]["properties"][
                        "claim_submissions"
                    ]
                    # Settlement is multi-turn and output-bounded. Asking one
                    # native call to serialize every accumulated opportunity
                    # repeatedly produced truncated tool arguments. Keep each
                    # closure batch small while allowing Judge verification
                    # between batches.
                    claims_schema["maxItems"] = 2
                    copied["function"]["description"] += (
                        " Submit at most two claims per call and return for "
                        "subsequent claim batches."
                    )
                control_subset.append(copied)
            controls = tuple(control_subset)
        return [dict(tool) for tool in controls]
    return [dict(tool) for tool in tools]


def _provider_tool_choice(
    context_mode: str,
    tools: list[dict[str, Any]],
) -> str:
    """Require a native call whenever the Host prompt exposes callable tools.

    Host decisions are either target tools or native control tools. Allowing a
    prose-only response made DeepSeek emit no JSON, invalid JSON, or an empty
    execute-tools intent, which then consumed generic repair turns. The caller
    retains a one-shot fallback to ``auto`` for gateways that reject
    ``tool_choice=required``.
    """

    return "required" if tools else "auto"


def _provider_response_diagnostics(result: Any) -> dict[str, Any]:
    """Record non-sensitive response shape for contract-failure diagnosis."""

    result = _canonical_provider_result(result)
    message = getattr(result, "message", None)
    message = dict(message) if isinstance(message, Mapping) else {}
    raw = getattr(result, "raw", None)
    raw = raw if isinstance(raw, Mapping) else {}
    choices = raw.get("choices") if isinstance(raw.get("choices"), list) else []
    choice = choices[0] if choices and isinstance(choices[0], Mapping) else {}
    content = _provider_message_text(message.get("content", ""))
    reasoning = _provider_message_text(message.get("reasoning_content", ""))
    tool_calls = _provider_message_tool_calls(message)
    diagnostic_tool_calls: list[dict[str, Any]] = []
    for call in tool_calls[:8]:
        arguments: Any = {}
        argument_error = ""
        try:
            arguments = tool_call_arguments(call)
        except (TypeError, ValueError) as exc:
            argument_error = f"{type(exc).__name__}: {exc}"
            arguments = (
                call.get("function", {}).get("arguments", "")
                if isinstance(call.get("function"), Mapping)
                else ""
            )
        rendered_arguments = json.dumps(
            redact_secrets(arguments),
            ensure_ascii=False,
            sort_keys=True,
            default=str,
        )
        diagnostic_tool_calls.append(
            {
                "call_id": str(call.get("id") or call.get("call_id") or "")[:160],
                "name": tool_call_function_name(call)[:160],
                "arguments": rendered_arguments[:4000],
                "arguments_truncated": len(rendered_arguments) > 4000,
                "argument_error": argument_error[:500],
            }
        )
    if not tool_calls:
        compatible_calls = getattr(result, "tool_calls", ()) or ()
        if isinstance(compatible_calls, (list, tuple)):
            tool_calls = tuple(
                dict(row) for row in compatible_calls if isinstance(row, Mapping)
            )
    parsed_content = _parse_json_value(content)
    decision_keys: list[str] = []
    decision_name = ""
    claim_submission_count = 0
    if isinstance(parsed_content, Mapping):
        decision_keys = sorted(str(key) for key in parsed_content)[:40]
        decision_name = str(parsed_content.get("decision") or "")[:80]
        raw_claims = parsed_content.get("claim_submissions")
        if isinstance(raw_claims, (list, tuple)):
            claim_submission_count = len(raw_claims)
        elif isinstance(raw_claims, Mapping):
            claim_submission_count = 1
    # Response heads can contain echoed credentials, bearer tokens or cookies.
    # Diagnostics are persisted as runtime events, so they follow the same
    # redaction boundary as tool arguments and evidence previews.
    return {
        "finish_reason": str(choice.get("finish_reason") or raw.get("finish_reason") or ""),
        "content_chars": len(content),
        "content_head": str(redact_secrets(content[:240])),
        "reasoning_chars": len(reasoning),
        "reasoning_head": str(redact_secrets(reasoning[:240])),
        "message_keys": sorted(str(key) for key in message),
        "tool_call_count": len(tool_calls),
        "tool_calls": diagnostic_tool_calls,
        "decision_name": decision_name,
        "decision_keys": decision_keys,
        "claim_submission_count": claim_submission_count,
    }


def _parse_exact_json_object(text: Any) -> dict[str, Any]:
    """Parse a JSON-only fallback without recovering arbitrary prose."""

    value = str(text or "").strip()
    if value.startswith("```"):
        lines = value.splitlines()
        if lines:
            lines = lines[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        value = "\n".join(lines).strip()
    if not value.startswith("{") or not value.endswith("}"):
        return {}
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        return {}
    return dict(parsed) if isinstance(parsed, Mapping) else {}


def _parse_truncated_decision_object(text: Any) -> dict[str, Any]:
    """Salvage a decision object truncated only at its outer braces.

    Some compatible providers stop after a complete decision/tool-call payload
    but omit one or more closing object braces. Only content that starts with a
    JSON object is considered, and the recovered object must contain a decision.
    """

    value = str(text or "").strip()
    if value.startswith("```"):
        lines = value.splitlines()[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        value = "\n".join(lines).strip()
    if not value.startswith("{"):
        return {}
    prefix = value.rstrip()
    stack: list[str] = []
    in_string = False
    escaped = False
    for char in prefix:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char in "[{":
            stack.append(char)
        elif char in "]}":
            expected = "[" if char == "]" else "{"
            if not stack or stack.pop() != expected:
                return {}
    if in_string:
        return {}
    if prefix.endswith(","):
        prefix = prefix[:-1].rstrip()
    candidate = prefix + "".join("}" if item == "{" else "]" for item in reversed(stack))
    try:
        parsed = json.loads(candidate)
    except json.JSONDecodeError:
        return {}
    if isinstance(parsed, Mapping) and str(parsed.get("decision") or "").strip():
        return dict(parsed)
    return {}


def _parse_leading_balanced_decision_object(text: Any) -> dict[str, Any]:
    """Parse one complete decision object followed by compatible-provider noise."""

    value = str(text or "").strip()
    if value.startswith("```"):
        lines = value.splitlines()[1:]
        value = "\n".join(lines).lstrip()
    if not value.startswith("{"):
        return {}
    depth = 0
    in_string = False
    escaped = False
    end_index = -1
    for index, char in enumerate(value):
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth < 0:
                return {}
            if depth == 0:
                end_index = index + 1
                break
    if end_index <= 0:
        return {}
    try:
        parsed = json.loads(value[:end_index])
    except (TypeError, ValueError):
        return {}
    if isinstance(parsed, Mapping) and str(parsed.get("decision") or "").strip():
        return dict(parsed)
    return {}


def _normalize_decision_claim_aliases(
    decision: Mapping[str, Any],
) -> dict[str, Any]:
    """Recover equivalent claim-array names without inventing claim content."""

    def _rows(value: Any, *, depth: int = 0) -> list[dict[str, Any]]:
        if depth > 2:
            return []
        if isinstance(value, str):
            try:
                parsed = json.loads(value)
            except (TypeError, ValueError):
                return []
            return _rows(parsed, depth=depth + 1)
        if isinstance(value, (list, tuple)):
            return [dict(row) for row in value if isinstance(row, Mapping)]
        if not isinstance(value, Mapping):
            return []
        for key in (
            "claim_submissions",
            "claims",
            "submissions",
            "items",
            "rows",
            "claim_rows",
            "claim_summaries",
        ):
            if key not in value:
                continue
            recovered = _rows(value.get(key), depth=depth + 1)
            if recovered:
                return recovered
        if value.get("obligation_id") or value.get("obligation_ref"):
            return [dict(value)]
        return []

    normalized = dict(decision)
    recovered_claims = _rows(normalized.get("claim_submissions"))
    if not recovered_claims:
        for alias in (
            "claims",
            "claim_submission",
            "claims_submissions",
            "submitted_claims",
            "submission",
            "claim_rows",
        ):
            recovered_claims = _rows(normalized.get(alias))
            if recovered_claims:
                break
    if recovered_claims:
        normalized["claim_submissions"] = recovered_claims
    return normalized


def _content_control_decision_is_actionable(decision: Mapping[str, Any]) -> bool:
    """Whether a text control decision is complete enough to override tools."""

    control = str(decision.get("decision") or "").strip()
    if control == "finish":
        return True
    if control == "submit_claims":
        normalized = _normalize_decision_claim_aliases(decision)
        claims = normalized.get("claim_submissions")
        return isinstance(claims, (list, tuple)) and bool(claims)
    if control == "record_state":
        return any(bool(decision.get(field)) for field in _HOST_TARGET_PROVIDER_STATE_FIELDS)
    if control == "request_gate":
        gate = decision.get("pending_gate")
        return isinstance(gate, Mapping) and bool(gate)
    return False


def _decision_from_provider_result(result: Any) -> dict[str, Any]:
    result = _canonical_provider_result(result)
    message = getattr(result, "message", None)
    content = _provider_message_text(
        message.get("content", "") if isinstance(message, Mapping) else ""
    )
    raw_content = message.get("content") if isinstance(message, Mapping) else None
    if isinstance(raw_content, (list, tuple)):
        for block in raw_content:
            if not isinstance(block, Mapping):
                continue
            block_text = _provider_message_text(block.get("text", ""))
            if not block_text.strip().startswith("{"):
                continue
            block_decision = _parse_exact_json_object(block_text)
            if not block_decision:
                block_decision = _parse_truncated_decision_object(block_text)
            if not block_decision:
                block_decision = _parse_leading_balanced_decision_object(block_text)
            if block_decision:
                block_decision["usage"] = dict(getattr(result, "usage", {}) or {})
                return block_decision
    reasoning_content = (
        _provider_message_text(message.get("reasoning_content", ""))
        if isinstance(message, Mapping)
        else ""
    )
    content_from_reasoning = False
    if not content and isinstance(message, Mapping):
        # Some OpenAI-compatible reasoning providers put the only usable text
        # block in ``reasoning_content``. Parsing it is safe here because a
        # decision is accepted only when the text itself is a JSON object.
        content = reasoning_content
        content_from_reasoning = True
        if reasoning_content:
            reasoning_decision = _parse_exact_json_object(reasoning_content)
            if reasoning_decision:
                reasoning_decision["usage"] = dict(getattr(result, "usage", {}) or {})
                return reasoning_decision
    tool_calls = _provider_message_tool_calls(message)
    if not tool_calls:
        compatible_calls = getattr(result, "tool_calls", ()) or ()
        if isinstance(compatible_calls, (list, tuple)):
            tool_calls = tuple(
                dict(row) for row in compatible_calls if isinstance(row, Mapping)
            )
    if not tool_calls and isinstance(message, Mapping):
        legacy_call = message.get("function_call")
        if isinstance(legacy_call, Mapping) and legacy_call:
            tool_calls = (dict(legacy_call),)
    if tool_calls and content:
        # Some OpenAI-compatible providers return a valid typed control decision
        # in content together with a stale native target call from the previous
        # turn. The control decision is explicit model intent; allowing the stale
        # call to win repeats a destructive action instead of submitting the
        # claim or settlement record the model just authored.
        content_decision = _parse_json_value(content)
        if (
            isinstance(content_decision, Mapping)
            and str(content_decision.get("decision") or "").strip()
            in {"submit_claims", "record_state", "finish", "request_gate"}
            and _content_control_decision_is_actionable(content_decision)
        ):
            decision = dict(content_decision)
            decision["usage"] = dict(getattr(result, "usage", {}) or {})
            return decision
    if tool_calls:
        control_names = {"submit_claims", "record_state", "finish", "request_gate"}
        typed_updates: dict[str, list[Any]] = {}
        action_calls: list[Any] = []
        control_calls: list[tuple[str, Any]] = []
        for raw_call in tool_calls:
            call = dict(raw_call)
            function_name = tool_call_function_name(call).strip()
            arguments = tool_call_arguments(call)
            # Some providers wrap a typed state field in the generic
            # ``tool_call`` function. Classify the nested capability before
            # deciding whether this is a target action or a state write.
            if function_name == "tool_call":
                try:
                    nested_name, nested_arguments, _reason = (
                        normalize_dynamic_tool_call_arguments(
                            dict(arguments)
                            if isinstance(arguments, Mapping)
                            else {}
                        )
                    )
                except (TypeError, ValueError):
                    nested_name = ""
                    nested_arguments = {}
                if nested_name:
                    function_name = nested_name
                    arguments = nested_arguments
            if function_name in _HOST_TARGET_PROVIDER_STATE_FIELDS:
                value = (
                    arguments.get(function_name)
                    or arguments.get("records")
                    or arguments.get("items")
                    or arguments
                ) if isinstance(arguments, Mapping) else arguments
                if not isinstance(value, list):
                    value = [value]
                typed_updates[function_name] = value
            elif function_name in control_names:
                control_calls.append((function_name, arguments))
            else:
                action_calls.append(raw_call)
        if typed_updates or control_calls:
            if len(control_calls) > 1:
                raise ValueError("multiple_control_calls_in_one_turn")
            if control_calls and action_calls:
                # Target actions and terminal/state control are separate
                # transactions. Execute the observed target action first and
                # defer the control intent to the next model turn instead of
                # turning a recoverable ordering choice into a contract failure.
                control_name, control_arguments = control_calls[0]
                decision = {
                    **typed_updates,
                    "decision": "execute_tools",
                    "reason": str(
                        content
                        or "provider requested target actions before control"
                    ),
                    "tool_calls": [
                        _tool_call_from_provider(row) for row in action_calls
                    ],
                    "_provider_deferred_control_calls": [
                        {
                            "decision": str(control_name),
                            "arguments": (
                                dict(control_arguments)
                                if isinstance(control_arguments, Mapping)
                                else control_arguments
                            ),
                        }
                    ],
                    "usage": dict(getattr(result, "usage", {}) or {}),
                }
                return decision
            decision: dict[str, Any] = {
                **typed_updates,
                "reason": str(content or "provider typed-state update"),
            }
            if "hypothesis_updates" in typed_updates:
                decision["_provider_control_hypothesis_updates"] = True
            if control_calls:
                control_name, control_arguments = control_calls[0]
                if not isinstance(control_arguments, Mapping):
                    raise ValueError(
                        f"provider_control_arguments_must_be_object:{control_name}"
                    )
                decision.update(dict(control_arguments))
                decision.update(typed_updates)
                decision["decision"] = control_name
            elif action_calls:
                # Typed state and target actions may be selected in the same
                # provider turn. Apply the typed update through the normal
                # decision contract and execute only the remaining real tools;
                # never send control fields to the tool gateway.
                decision["decision"] = "execute_tools"
                decision["tool_calls"] = [
                    _tool_call_from_provider(row) for row in action_calls
                ]
            else:
                decision["decision"] = "record_state"
            decision["usage"] = dict(getattr(result, "usage", {}) or {})
            return decision
        if len(tool_calls) == 1:
            call = dict(tool_calls[0])
            control_name = tool_call_function_name(call).strip()
            control_arguments = tool_call_arguments(call)
            if control_name == "tool_call":
                # Some providers wrap typed state writes in the generic
                # tool_call function instead of emitting the documented JSON
                # decision.  Unwrap the nested capability before deciding
                # whether this is a target action or a state write.
                try:
                    nested_name, nested_arguments, _reason = (
                        normalize_dynamic_tool_call_arguments(
                            dict(control_arguments)
                            if isinstance(control_arguments, Mapping)
                            else {}
                        )
                    )
                except (TypeError, ValueError):
                    nested_name = ""
                    nested_arguments = {}
                if nested_name:
                    control_name = nested_name
                    control_arguments = nested_arguments
            if control_name in control_names:
                if isinstance(control_arguments, Mapping):
                    decision = dict(control_arguments)
                    decision["decision"] = control_name
                    decision["usage"] = dict(getattr(result, "usage", {}) or {})
                    return decision
        parsed = _parse_json_value(str(content or ""))
        decision = dict(parsed) if isinstance(parsed, Mapping) else {}
        if not decision:
            decision["reason"] = str(content or "model selected tools")
        decision["decision"] = "execute_tools"
        decision["tool_calls"] = [
            _tool_call_from_provider(row) for row in tool_calls
        ]
        decision["usage"] = dict(getattr(result, "usage", {}) or {})
        return decision
    parsed = _parse_exact_json_object(content)
    if not parsed and not content_from_reasoning:
        parsed = _parse_truncated_decision_object(content)
    if not parsed and not content_from_reasoning:
        parsed = _parse_leading_balanced_decision_object(content)
    if not parsed and reasoning_content:
        # A compatible provider can emit a short non-JSON acknowledgement in
        # ``content`` while placing the actual decision object in
        # ``reasoning_content``. Prefer a parseable reasoning JSON object over a
        # spurious contract repair; the normal content path remains first.
        parsed = _parse_exact_json_object(reasoning_content)
    if not isinstance(parsed, Mapping) or not parsed:
        raise ValueError("Host target model did not return a JSON decision")
    decision = dict(parsed)
    text_tool_calls = _decision_tool_call_rows(decision)
    if text_tool_calls:
        # Prefer a concrete action over a stale/missing decision label.  The
        # provider may return a bare function-call object, an actions alias, or
        # an execute_tools decision with tool_calls serialized inside content.
        decision["decision"] = "execute_tools"
        decision["tool_calls"] = [
            _tool_call_from_provider(row) for row in text_tool_calls
        ]
    decision["usage"] = dict(getattr(result, "usage", {}) or {})
    return decision


def _tool_call_from_provider(call: Mapping[str, Any]) -> dict[str, Any]:
    function_name = (
        tool_call_function_name(dict(call)).strip()
        or str(call.get("tool_id") or call.get("tool") or "").strip()
    )
    tool_id = internal_tool_id_from_function_name(function_name) or function_name
    if not tool_id:
        raise ValueError("Host target model tool call has no tool id")
    call_id = str(call.get("id") or call.get("call_id") or "").strip()
    if not call_id:
        # Some OpenAI-compatible providers omit the call id even though the
        # function name and arguments are complete.  The provider protocol still
        # needs an id to pair the following tool row; synthesize one at the
        # adapter boundary instead of failing the entire target session.
        call_id = f"host-call-{uuid.uuid4().hex}"
    arguments = tool_call_arguments(dict(call))
    if not arguments:
        direct_arguments = call.get("arguments", call.get("input", call.get("parameters")))
        if isinstance(direct_arguments, Mapping):
            arguments = dict(direct_arguments)
        elif isinstance(direct_arguments, str) and direct_arguments.strip():
            parsed_arguments = _parse_json_value(direct_arguments)
            if isinstance(parsed_arguments, Mapping):
                arguments = dict(parsed_arguments)
    if arguments:
        # Some OpenAI-compatible providers preserve the dynamic wrapper inside
        # a native function call: function.name=kali_bash_exec with
        # arguments={"tool_id":"kali_bash_exec","arguments":{...}}. Detect only
        # a self-identifying wrapper so tools that legitimately use a nested
        # ``tool_id`` field (for example an effect probe) keep their schema.
        # Some providers wrap the dynamic call twice, yielding
        # ``arguments.arguments.tool_id``. Peel only self-identifying wrappers and
        # stop immediately on the first real tool schema.
        for _ in range(3):
            nested_tool_id, nested_arguments, _nested_reason = (
                normalize_dynamic_tool_call_arguments(arguments)
            )
            if nested_tool_id != tool_id or not isinstance(nested_arguments, Mapping):
                break
            normalized_arguments = dict(nested_arguments)
            if normalized_arguments == arguments:
                break
            arguments = normalized_arguments
    return {
        "call_id": call_id,
        "tool_id": tool_id,
        "arguments": arguments,
    }


def _parallel_safe_tool(registry: Any, call: Mapping[str, Any]) -> bool:
    tool_id = str(call.get("tool_id") or "").strip()
    arguments = (
        dict(call.get("arguments") or {})
        if isinstance(call.get("arguments"), Mapping)
        else {}
    )
    if tool_id == "tool_call":
        try:
            nested_tool_id, nested_arguments, _reason = (
                normalize_dynamic_tool_call_arguments(arguments)
            )
        except (TypeError, ValueError):
            return False
        if not nested_tool_id:
            return False
        tool_id = nested_tool_id
        arguments = nested_arguments
    # First-party discovery/read tools are implemented by the worker runtime,
    # not by the native ToolRegistry.  Resolving them as registry entries made
    # a harmless parallel batch (curl_http_probe + tool_search) raise
    # KeyError("Unknown tool_id: tool_search") before either call could run and
    # converted the whole Host session into a failed run.  Keep the safe,
    # read-only part of that surface explicit; everything unknown remains
    # serial/fail-closed.
    if tool_id in {
        "tool_search",
        "tool_detail",
        "resource_read",
        "prompt_get",
        "online_search",
        "run_history_search",
    }:
        return True
    tool_id = registry.resolve(tool_id)
    if not registry.has(tool_id):
        return False
    spec = registry.get(tool_id)
    return bool(
        getattr(spec, "repeatable", False)
        and not getattr(spec, "mutates_target_state", True)
        and str(getattr(spec, "auth_requirement", "none") or "none") == "none"
        and not bool(arguments.get("fresh_observation"))
    )


def _read_evidence_bytes(
    runtime: Any,
    uri: str,
    *,
    max_bytes: int | None = None,
) -> bytes | None:
    text = str(uri or "").strip()
    if not text:
        return None
    direct = Path(text)
    candidates = [direct]
    store = getattr(runtime, "store", None)
    run_dir = getattr(store, "run_dir", None)
    if run_dir is not None:
        root = Path(run_dir)
        candidates.extend((root / text, root / direct.name))
    for candidate in candidates:
        try:
            if candidate.is_file():
                if max_bytes is None:
                    return candidate.read_bytes()
                with candidate.open("rb") as handle:
                    return handle.read(max(1, int(max_bytes)))
        except OSError:
            continue
    return None


def _load_host_coverage_gaps(
    client: Any,
    *,
    engagement_id: str,
) -> dict[str, Any]:
    """Read the same coverage ledger the report and self-audit consume."""

    try:
        payload = client.get_json(
            f"/engagements/{quote(engagement_id, safe='')}/events?limit=2000"
        )
    except Exception:  # noqa: BLE001 - guidance must not block execution
        return {}
    rows = payload.get("events") if isinstance(payload, Mapping) else None
    if not isinstance(rows, list):
        return {}
    events = [
        SimpleNamespace(
            event_type=str(row.get("event_type") or ""),
            payload=row.get("payload") if isinstance(row.get("payload"), Mapping) else {},
        )
        for row in rows
        if isinstance(row, Mapping)
    ]
    return coverage_gap_guidance(events)


def _judge_messages(
    claims: tuple[dict[str, Any], ...],
    state: HostTargetLoopState,
    *,
    read_bytes: Any | None = None,
) -> list[dict[str, Any]]:
    evidence = _judge_evidence(
        claims,
        state,
        read_bytes=read_bytes,
    )
    coverage_missing, coverage_snapshot = _coverage_claim_gate(state)
    # The evidence catalog grows as the run discovers facts. It therefore
    # belongs in the dynamic claim request; putting it in the target prefix made
    # every early Judge call rewrite the supposedly stable cache anchor.
    persisted_chunks = [
        [
            dict(row)
            for row in chunk
            if isinstance(row, Mapping)
        ]
        for chunk in state.budget.get("judge_catalog_checkpoints") or ()
        if isinstance(chunk, (list, tuple))
        and len(chunk) == _JUDGE_EVIDENCE_CATALOG_CHUNK_SIZE
    ][:4]
    if persisted_chunks:
        evidence_catalog_chunks = persisted_chunks
    else:
        evidence_catalog = [
            {
                "fact_id": str(row.get("fact_id") or ""),
                "kind": str(row.get("kind") or ""),
                "target": str(row.get("target") or ""),
                "summary": str(redact_secrets(str(row.get("summary") or "")))[:240],
                "evidence_refs": list(row.get("evidence_refs") or ())[:4],
            }
            # Legacy/in-memory states get deterministic sealed chunks. New Host
            # runs persist checkpoints so fact pruning cannot rewrite the anchor.
            for row in (
                dict(item)
                for item in state.evidence_facts[:_JUDGE_EVIDENCE_CATALOG_LIMIT]
                if isinstance(item, Mapping)
            )
        ]
        evidence_catalog_chunks = [
            evidence_catalog[index : index + _JUDGE_EVIDENCE_CATALOG_CHUNK_SIZE]
            for index in range(
                0,
                len(evidence_catalog),
                _JUDGE_EVIDENCE_CATALOG_CHUNK_SIZE,
            )
            if len(
                evidence_catalog[index : index + _JUDGE_EVIDENCE_CATALOG_CHUNK_SIZE]
            )
            == _JUDGE_EVIDENCE_CATALOG_CHUNK_SIZE
        ]
    claim_rows = [dict(claim) for claim in claims]
    claim_is_coverage = any(
        str(claim.get("claim_kind") or claim.get("kind") or "").strip().lower()
        == "coverage"
        or str(
            claim.get("claim_class")
            or claim.get("class")
            or claim.get("category")
            or ""
        ).strip().lower()
        == "target_review"
        for claim in claim_rows
    )
    stable_context_payload: dict[str, Any] = {
        "schema_version": "netsec.claim_judge_request/2",
        "message_kind": "stable_target_context",
        "target": state.target,
        "judge_rules": {
            "cite_only_target_bound_evidence": True,
            "reject_report_field_overclaim": True,
            "one_verdict_per_submission": True,
            "catalog_is_context_not_proof": True,
        },
    }
    claim_payload: dict[str, Any] = {
        "schema_version": "netsec.claim_judge_request/2",
        "message_kind": "claim_specific_request",
        "claims": claim_rows,
        "cited_evidence_ids": _claim_evidence_ids(claims),
        "claim_obligations": _judge_obligations(claims, state),
        "evidence": evidence,
    }
    if claim_is_coverage:
        claim_payload["live_coverage"] = coverage_snapshot
    head_messages = [
        {
            "role": "system",
            "content": (
                "You are the independent evidence judge for one authorized Host target. "
                "Judge each submitted claim only from the cited target-bound evidence. "
                "Return JSON: {\"verdicts\":[{\"obligation_id\":\"...\","
                "\"status\":\"accepted|refuted|inconclusive|needs_evidence|not_attempted\","
                "\"evidence_refs\":[\"...\"],\"missing\":[\"...\"],\"reason\":\"...\","
                "\"supported_core\":\"only the mechanism/effect the cited evidence actually establishes, or empty string\","
                "\"claim_kind\":\"finding|observation|coverage\","
                f"\"evidence_shape\":\"one of {', '.join(EVIDENCE_SHAPE_NAMES)} or {CUSTOM_SHAPE_PLACEHOLDER}\","
                "\"sensitivity_basis\":[\"why an exposed value/function is sensitive, for exposure classes\"],"
                "\"counterexample\":{\"request\":\"the exact control/replay\",\"observed_result\":\"what falsified the claim\",\"evidence_refs\":[\"...\"]},"
                "\"self_review\":{\"counter_hypothesis\":\"another explanation for the same bytes\","
                "\"ruled_out\":true|false}}]}. "
                "Every submission must receive exactly one verdict. Judge the exact "
                "obligation text: if the evidence establishes only a narrower or "
                "different condition (for example authenticated-only rather than "
                "pre-auth), refute that exact obligation with a reproducible "
                "counterexample; do not force an acceptance. "
                "For finding claims, verify that report_fields title, risk_level, impact, "
                "poc, and remediation are supported at the stated depth. A technically valid "
                "claim whose report_fields overstate impact must be refuted or returned as "
                "needs_evidence and must populate supported_core with the exact narrower "
                "mechanism the evidence does support; never invent replacement report text yourself. "
                "Exposure evidence is complete for an exposure-scoped claim: an anonymous or "
                "credentialed reachability/readback proof can establish that a setup/list/debug "
                "surface or file is exposed without also executing its destructive action. "
                "Do not require a reset/write action unless the claim asserts that action; reject "
                "only the unsupported overclaim while preserving the narrower exposure in "
                "supported_core. Likewise, cookie-attribute evidence supports only the stated "
                "attribute/scope limitation unless script access or session replay is cited. "
                "A refuted verdict must include the counterexample object. One "
                "reproducible control that contradicts the exact assertion is enough; "
                "do not require exhaustive path variants or proof of a negative beyond "
                "the obligation's stated scope. An accepted verdict must use one exact "
                "token from the evidence_shape vocabulary (or other:<mechanism>), not a "
                "sentence. Never infer a "
                "vulnerability from reachability, a version string, or a platform opinion. "
                "When claim_obligations supplies accepted_evidence_shapes for an "
                "obligation, choose the mechanism that actually occurred from that list. "
                "Prior Judge turns in this conversation are non-authoritative context: "
                "they can guide consistency but cannot prove the current claim. Only the "
                "current claim's cited target-bound evidence may support its verdict."
            ),
        },
        {
            "role": "user",
            "content": json.dumps(
                stable_context_payload,
                ensure_ascii=False,
                sort_keys=True,
                default=str,
            ),
        },
        *(
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "schema_version": "netsec.claim_judge_request/2",
                        "message_kind": "evidence_catalog_checkpoint",
                        "chunk_index": index,
                        "chunk_size": len(chunk),
                        "evidence_catalog": chunk,
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                    default=str,
                ),
            }
            for index, chunk in enumerate(evidence_catalog_chunks)
        ),
    ]
    frozen_head = state.budget.get("judge_cache_head_messages")
    if isinstance(frozen_head, list) and frozen_head and all(
        isinstance(row, Mapping) for row in frozen_head
    ):
        head_messages = [dict(row) for row in frozen_head]
    else:
        state.budget["judge_cache_head_messages"] = [
            dict(row) for row in head_messages
        ]
    state.budget["judge_cache_head_message_count"] = len(head_messages)
    history = [
        dict(row)
        for row in state.budget.get("judge_conversation") or ()
        if isinstance(row, Mapping)
    ]
    known_catalog_fact_ids: set[str] = set()
    for message in (*head_messages, *history):
        try:
            content = json.loads(str(message.get("content") or ""))
        except (TypeError, ValueError):
            continue
        if not isinstance(content, Mapping):
            continue
        for row in content.get("evidence_catalog") or ():
            if not isinstance(row, Mapping):
                continue
            fact_id = str(row.get("fact_id") or "").strip()
            if fact_id:
                known_catalog_fact_ids.add(fact_id)
    new_catalog_messages = [
        {
            "role": "user",
            "content": json.dumps(
                {
                    "schema_version": "netsec.claim_judge_request/2",
                    "message_kind": "evidence_catalog_checkpoint",
                    "chunk_index": index,
                    "chunk_size": len(chunk),
                    "evidence_catalog": chunk,
                },
                ensure_ascii=False,
                sort_keys=True,
                default=str,
            ),
        }
        for index, chunk in enumerate(evidence_catalog_chunks)
        if any(
            str(row.get("fact_id") or "").strip()
            and str(row.get("fact_id") or "").strip()
            not in known_catalog_fact_ids
            for row in chunk
            if isinstance(row, Mapping)
        )
    ]
    claim_message = {
        "role": "user",
        "content": json.dumps(
            claim_payload,
            ensure_ascii=False,
            sort_keys=True,
            default=str,
        ),
    }
    return [*head_messages, *history, *new_catalog_messages, claim_message]


def _judge_message_hashes(messages: Sequence[Mapping[str, Any]]) -> list[str]:
    return [
        hashlib.sha256(
            json.dumps(
                dict(row),
                ensure_ascii=False,
                sort_keys=True,
                default=str,
            ).encode("utf-8")
        ).hexdigest()
        for row in messages
    ]


def _record_judge_conversation_turn(
    state: HostTargetLoopState,
    base_messages: list[dict[str, Any]],
    assistant_content: str,
    *,
    completed_request_hashes: Sequence[str] | None = None,
) -> None:
    """Append the successful Judge exchange so the next call reuses its prefix."""

    head_count = _non_negative_int(
        state.budget.get("judge_cache_head_message_count")
    )
    history = [
        dict(row)
        for row in state.budget.get("judge_conversation") or ()
        if isinstance(row, Mapping)
    ]
    new_messages = [
        dict(row) for row in base_messages[head_count + len(history) :]
    ]
    if new_messages:
        history.extend(new_messages)
    history.append({"role": "assistant", "content": assistant_content})
    if len(history) > _JUDGE_CONVERSATION_MAX_MESSAGES:
        history = history[-_JUDGE_CONVERSATION_KEEP_MESSAGES:]
    state.budget["judge_conversation"] = history
    if completed_request_hashes is not None:
        state.budget["judge_last_request_message_hashes"] = list(
            completed_request_hashes
        )


def _claim_judge_batches(
    claims: Sequence[Mapping[str, Any]],
) -> tuple[tuple[dict[str, Any], ...], ...]:
    """Pair compact claims while keeping verbose verdicts independently recoverable."""

    rows = [dict(claim) for claim in claims if isinstance(claim, Mapping)]
    batches: list[tuple[dict[str, Any], ...]] = []
    index = 0
    while index < len(rows):
        current = rows[index]
        if index + 1 < len(rows):
            following = rows[index + 1]
            pair_chars = len(
                json.dumps(
                    [current, following],
                    ensure_ascii=False,
                    sort_keys=True,
                    default=str,
                )
            )
            if pair_chars <= _CLAIM_JUDGE_BATCH_MAX_SOURCE_CHARS:
                batches.append((current, following))
                index += 2
                continue
        batches.append((current,))
        index += 1
    return tuple(batches)


def _coverage_claim_gate(
    state: HostTargetLoopState,
) -> tuple[tuple[str, ...], dict[str, Any]]:
    settlement = settlement_reading(state)
    counts = settlement.get("counts") if isinstance(settlement.get("counts"), Mapping) else {}
    unreviewed = settlement.get("unreviewed_applicability_units") or ()
    unvisited = settlement.get("unvisited_surface_endpoints") or ()
    missing: list[str] = []
    if int(counts.get("mechanism") or 0):
        missing.append(
            f"unresolved_coverage_requirements:{int(counts.get('mechanism') or 0)}"
        )
    if int(counts.get("surface_review") or 0):
        missing.append(f"unreviewed_input_units:{len(unreviewed)}")
    if int(counts.get("endpoint_visit") or 0):
        missing.append(f"unvisited_endpoints:{len(unvisited)}")
    unresolved_reviews = settlement.get("unresolved_surface_reviews") or ()
    if int(counts.get("surface_review") or 0) and unresolved_reviews:
        missing.append(f"unresolved_surface_reviews:{len(unresolved_reviews)}")
    if int(counts.get("mutation") or 0):
        unresolved_mutations = settlement.get("unresolved_durable_mutations") or ()
        missing.append(f"unresolved_durable_mutations:{len(unresolved_mutations)}")
    if int(counts.get("proof") or 0):
        missing.append(f"unresolved_proof_obligations:{int(counts.get('proof') or 0)}")
    if int(counts.get("evidence_triage") or 0):
        missing.append(f"evidence_triage_debt:{int(counts.get('evidence_triage') or 0)}")
    if int(counts.get("inventory_overflow") or 0):
        missing.append(
            f"inventory_overflow:{int(counts.get('inventory_overflow') or 0)}"
        )
    if not missing and not settlement.get("complete"):
        missing.append("canonical_coverage_incomplete")
    snapshot = {
        "resolved": not missing,
        "missing": missing,
        "coverage_resolution": settlement.get("coverage_resolution") or {},
        "unreviewed_units": list(unreviewed)[:48],
        "unvisited_endpoints": list(unvisited)[:48],
        "unresolved_surface_reviews": list(unresolved_reviews)[:48],
        "uncovered_candidate_inputs": list(
            settlement.get("uncovered_candidate_inputs") or ()
        )[:48],
        "unresolved_durable_mutations": list(
            settlement.get("unresolved_durable_mutations") or ()
        )[:48],
        "canonical_coverage": settlement.get("canonical_coverage") or {},
    }
    return tuple(missing), snapshot


def _enforce_coverage_claim_truth(
    verdicts: tuple[dict[str, Any], ...],
    claims: tuple[dict[str, Any], ...],
    state: HostTargetLoopState,
) -> tuple[dict[str, Any], ...]:
    """Keep a coverage claim and the finish gate on the same live ledger.

    r55 accepted a target-review claim while 21 input/class requirements were
    still open.  The model then treated coverage as closed, consumed its repair
    window on an unrelated XSS obligation, and the finish gate produced
    ``partial_after_settlement_budget``.  A coverage acceptance is a state fact,
    so it may only stand when the same canonical reading used by finish is
    clean.
    """

    claims_by_id = {
        str(
            claim.get("obligation_id")
            or claim.get("obligation_ref")
            or claim.get("claim_id")
            or ""
        ).strip(): claim
        for claim in claims
        if isinstance(claim, Mapping)
    }
    missing, snapshot = _coverage_claim_gate(state)
    if not missing:
        return verdicts
    enforced: list[dict[str, Any]] = []
    for raw in verdicts:
        row = dict(raw)
        claim_id = str(
            row.get("obligation_id")
            or row.get("obligation_ref")
            or row.get("claim_id")
            or ""
        ).strip()
        claim = claims_by_id.get(claim_id, {})
        is_coverage_claim = (
            str(row.get("claim_kind") or claim.get("claim_kind") or "").strip().lower()
            == "coverage"
            or str(
                row.get("claim_class")
                or claim.get("claim_class")
                or row.get("class")
                or claim.get("class")
                or ""
            ).strip().lower()
            == "target_review"
        )
        status = str(row.get("status") or row.get("verdict") or "").strip().lower()
        if is_coverage_claim and status in {"accepted", "confirmed", "validated"}:
            row["status"] = "needs_evidence"
            row["missing"] = list(missing)
            row["coverage_reading"] = snapshot
            reason = str(row.get("reason") or "").strip()
            row["reason"] = (
                "The live coverage ledger is not resolved. "
                + "Review the named input units and requirements or persist an "
                + "evidence-backed disposition before claiming coverage. "
                + reason
            ).strip()
        enforced.append(row)
    return tuple(enforced)


def _judge_contract_issues(
    rows: list[Mapping[str, Any]],
    claims: tuple[dict[str, Any], ...],
) -> tuple[str, ...]:
    """Return Judge-row defects the independent Judge must correct itself."""

    issues: list[str] = []
    submitted = {
        str(
            claim.get("obligation_id")
            or claim.get("obligation_ref")
            or ""
        ).strip()
        for claim in claims
        if str(
            claim.get("obligation_id")
            or claim.get("obligation_ref")
            or ""
        ).strip()
    }
    judged: list[str] = []
    for row in rows:
        obligation_id = str(
            row.get("obligation_id")
            or row.get("obligation_ref")
            or ""
        ).strip()
        if not obligation_id:
            issues.append("judge_row_without_obligation_id")
            continue
        judged.append(obligation_id)
        status = str(row.get("status") or row.get("verdict") or "").strip().lower()
        if status == "accepted":
            raw_shapes = row.get("evidence_shapes") or row.get("evidence_shape") or ()
            shape_values = (
                raw_shapes
                if isinstance(raw_shapes, (list, tuple))
                else str(raw_shapes).replace("|", ",").split(",")
            )
            normalized_shapes = [
                str(value or "").strip().lower().replace("-", "_")
                for value in shape_values
                if str(value or "").strip()
            ]
            if not normalized_shapes or any(
                shape not in EVIDENCE_SHAPE_NAMES and not custom_shape_name(shape)
                for shape in normalized_shapes
            ):
                issues.append(f"judge_row_invalid_evidence_shape:{obligation_id}")
            claim_class = str(
                row.get("claim_class")
                or row.get("class")
                or row.get("category")
                or ""
            ).strip().lower().replace("-", "_")
            claim = next(
                (
                    item
                    for item in claims
                    if str(
                        item.get("obligation_id")
                        or item.get("obligation_ref")
                        or ""
                    ).strip()
                    == obligation_id
                ),
                {},
            )
            canonical = canonicalize_judgement_item(
                {
                    **dict(row),
                    "category": claim_class or row.get("category") or "",
                    "class": claim_class or row.get("class") or "",
                    "target": str(row.get("target") or claim.get("target") or ""),
                    "method": str(row.get("method") or claim.get("method") or ""),
                    "parameter": str(
                        row.get("parameter")
                        or claim.get("parameter")
                        or ""
                    ),
                },
                declared_class=claim_class,
                declared_target=str(claim.get("target") or ""),
            )
            if str(canonical.get("status") or "") != "accepted":
                canonical_missing = list(
                    canonical.get("missing") or ("evidence_standard",)
                )
                issues.append(
                    f"judge_row_evidence_standard:{obligation_id}:"
                    + ",".join(str(value) for value in canonical_missing)
                )
            if claim_class in {
                "info_disclosure",
                "access_control",
                "idor",
                "autoindex",
                "secret_leak",
            } and not row.get("sensitivity_basis"):
                issues.append(f"judge_row_without_sensitivity_basis:{obligation_id}")
            if not str(row.get("reason") or "").strip():
                issues.append(f"judge_row_without_reason:{obligation_id}")
    missing = sorted(submitted.difference(judged))
    extra = sorted(set(judged).difference(submitted))
    duplicates = sorted(
        obligation_id
        for obligation_id in set(judged)
        if judged.count(obligation_id) > 1
    )
    if missing:
        issues.append("judge_missing_obligations:" + ",".join(missing))
    if extra:
        issues.append("judge_unknown_obligations:" + ",".join(extra))
    if duplicates:
        issues.append("judge_duplicate_obligations:" + ",".join(duplicates))
    return tuple(dict.fromkeys(issues))


def _judge_obligations(
    claims: tuple[dict[str, Any], ...],
    state: HostTargetLoopState,
) -> list[dict[str, Any]]:
    obligation_ids = list(
        dict.fromkeys(
            str(
                claim.get("obligation_id")
                or claim.get("obligation_ref")
                or ""
            ).strip()
            for claim in claims
            if str(
                claim.get("obligation_id")
                or claim.get("obligation_ref")
                or ""
            ).strip()
        )
    )
    rows: list[dict[str, Any]] = []
    for obligation_id in obligation_ids[:48]:
        obligation = state.obligations.get(obligation_id)
        if not isinstance(obligation, Mapping):
            continue
        claim_class = str(
            obligation.get("claim_class")
            or obligation.get("class")
            or obligation.get("category")
            or ""
        )
        rows.append(
            {
                "obligation_id": obligation_id,
                "claim_class": claim_class,
                "accepted_evidence_shapes": list(
                    accepted_evidence_shapes_for_class(claim_class)
                ),
                "claim_kind": obligation.get("claim_kind") or "",
                "claim": str(obligation.get("claim") or "")[:1200],
                "target": obligation.get("target") or state.target,
                "method": obligation.get("method") or "",
                "parameter": (
                    obligation.get("parameter")
                    or obligation.get("param")
                    or ""
                ),
                "required_depth": obligation.get("required_depth") or "",
                "evidence_criteria": list(
                    obligation.get("evidence_criteria") or ()
                )[:16],
                "falsification_criteria": list(
                    obligation.get("falsification_criteria") or ()
                )[:16],
                "evidence_refs": list(
                    obligation.get("evidence_refs") or ()
                )[:24],
                "report_fields": dict(
                    obligation.get("report_fields")
                    if isinstance(obligation.get("report_fields"), Mapping)
                    else {}
                ),
            }
        )
    return rows


def _judge_evidence(
    claims: tuple[dict[str, Any], ...],
    state: HostTargetLoopState,
    *,
    read_bytes: Any | None,
    max_evidence: int = 96,
    max_content_chars: int = 48_000,
) -> dict[str, dict[str, Any]]:
    cited = _claim_evidence_ids(claims)
    ordered_ids = cited[:max_evidence]
    rows: dict[str, dict[str, Any]] = {}
    remaining = max_content_chars
    for evidence_id in ordered_ids:
        record = state.evidence_index.get(evidence_id)
        if not isinstance(record, Mapping):
            continue
        row = {
            "artifact_uri": record.get("artifact_uri"),
            "artifact_hash": record.get("artifact_hash"),
            "target_binding": record.get("target_binding"),
            "summary": record.get("summary"),
            "key_facts": list(record.get("key_facts") or ())[:8],
            "agent_read": bool(record.get("agent_read")),
        }
        if read_bytes is not None and remaining > 0:
            content = read_bytes(str(record.get("artifact_uri") or ""))
            if isinstance(content, bytes):
                decoded = content.decode("utf-8", errors="replace")
                preview = str(redact_secrets(decoded))[:remaining]
                row["content_preview"] = preview
                row["content_truncated"] = len(decoded) > len(preview)
                remaining -= len(preview)
        rows[evidence_id] = row
    return rows


def _claim_evidence_ids(
    claims: tuple[dict[str, Any], ...],
) -> list[str]:
    cited: list[str] = []
    for claim in claims:
        value = claim.get("evidence_refs") or claim.get("evidence_ref")
        cited.extend(
            str(item).strip()
            for item in (
                (value,) if isinstance(value, str) else (value or ())
            )
            if str(item).strip()
        )
    return list(dict.fromkeys(cited))


def _parse_json_value(text: str) -> Any:
    value = str(text or "").strip()
    if value.startswith("```"):
        lines = value.splitlines()
        if lines:
            lines = lines[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        value = "\n".join(lines).strip()
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        start = value.find("{")
        end = value.rfind("}")
        if start < 0 or end <= start:
            return None
        try:
            return json.loads(value[start : end + 1])
        except json.JSONDecodeError:
            return None


def _claim_judge_rows_from_content(
    content: str,
    claims: Mapping[str, Any] | Sequence[Mapping[str, Any]],
) -> tuple[list[dict[str, Any]], tuple[str, ...]]:
    """Parse one independent Judge answer without inventing a verdict.

    The Judge may return either the documented envelope
    ``{"verdicts": [...]}`` or one bare verdict row.  Everything else is a
    repairable contract issue.  Keeping this normalization separate makes the
    retry path apply equally to malformed JSON, an empty answer and a
    structurally invalid row.
    """

    parsed = _parse_json_value(content)
    if isinstance(parsed, Mapping) and (
        "verdicts" in parsed or "rows" in parsed
    ):
        raw_rows = parsed.get("verdicts")
        if raw_rows is None:
            raw_rows = parsed.get("rows")
    elif isinstance(parsed, Mapping) and (
        parsed.get("obligation_id") or parsed.get("obligation_ref")
    ):
        raw_rows = [parsed]
    else:
        raw_rows = parsed
    if not isinstance(raw_rows, list):
        return [], ("judge_output_not_verdict_list",)
    rows = [dict(row) for row in raw_rows if isinstance(row, Mapping)]
    if not rows:
        return [], ("judge_output_has_no_verdict_rows",)
    claim_rows = (
        (dict(claims),)
        if isinstance(claims, Mapping)
        else tuple(dict(claim) for claim in claims if isinstance(claim, Mapping))
    )
    return rows, _judge_contract_issues(rows, claim_rows)


def _claim_judge_fallback_verdict(
    claim: Mapping[str, Any],
    issues: Sequence[str],
) -> dict[str, Any]:
    """Keep one malformed verification retryable without accepting the claim."""

    evidence_refs = _claim_evidence_ids((dict(claim),))
    return {
        "obligation_id": str(
            claim.get("obligation_id")
            or claim.get("obligation_ref")
            or ""
        ).strip(),
        "status": "needs_evidence",
        "evidence_refs": evidence_refs,
        "missing": ["independent_judge_contract_invalid"],
        "reason": (
            "Independent Judge output remained invalid after a bounded "
            "correction turn; the claim was kept open for resubmission. "
            + "; ".join(issues[:8])
        ),
    }


def _recover_independent_claim_judge_rows(
    rows: Sequence[Mapping[str, Any]],
    claims: Sequence[Mapping[str, Any]],
    issues: Sequence[str],
) -> list[dict[str, Any]]:
    """Keep individually valid verdict rows from a malformed batch."""

    recovered: list[dict[str, Any]] = []
    for claim in claims:
        obligation_id = str(
            claim.get("obligation_id") or claim.get("obligation_ref") or ""
        ).strip()
        row = next(
            (
                dict(candidate)
                for candidate in rows
                if str(
                    candidate.get("obligation_id")
                    or candidate.get("obligation_ref")
                    or ""
                ).strip()
                == obligation_id
            ),
            None,
        )
        row_issues = (
            _judge_contract_issues((row,), (dict(claim),))
            if row is not None
            else ()
        )
        recovered.append(
            row
            if row is not None and not row_issues
            else _claim_judge_fallback_verdict(claim, issues)
        )
    return recovered
