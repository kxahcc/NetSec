"""Control-plane composition for the shadow Host target Agent loop."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from jsonschema import Draft202012Validator

from netsec_legacy_v2_runtime.host_target_adapters import (
    HostTargetAdapterContractError,
    HostClaimJudgeAdapter,
    HostClaimProvider,
    HostToolGatewayAdapter,
    HostTargetEventEmitter,
)
from netsec_legacy_v2_runtime.host_target_context import HostTargetPromptAssembler
from netsec_legacy_v2_runtime.host_target_loop import HostTargetLoopState
from netsec_agent_framework.tool_gateway import (
    ExecutionCancellation,
    ToolGateway,
    durable_mutation_signal,
)

from agent.core.tool_registry import ToolRegistry
from agent.core.provider_tool_schema import provider_tool_definition

from netsec_control_plane.evidence_replay import verify_judgements
from netsec_control_plane.event_emitter import emit_control_plane_event
from netsec_control_plane.judgement_ledger import canonicalize_judgement_item
from netsec_control_plane.judgement_self_review import apply_self_review_gate
from netsec_control_plane.tool_capabilities import AgentToolCapabilityCatalog


def build_host_target_event_emitter(
    store: Any,
    *,
    actor: str = "host_target_agent",
) -> HostTargetEventEmitter:
    """Bind Host session events to the control-plane append-only ledger."""

    def emit(
        event_type: str,
        payload: dict[str, Any],
        state: HostTargetLoopState,
    ) -> Any:
        fingerprint = hashlib.sha256(
            json.dumps(
                {
                    "engagement_id": state.engagement_id,
                    "run_id": state.host_run_id,
                    "event_type": event_type,
                    "payload": payload,
                },
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
                default=str,
            ).encode("utf-8")
        ).hexdigest()
        return emit_control_plane_event(store,
            state.engagement_id,
            event_id=f"evt_host_{fingerprint}",
            event_type=event_type,
            actor=actor,
            payload=dict(payload),
            run_id=state.host_run_id or None,
            mission_id=state.mission_id or None,
        )

    return emit


def build_control_plane_tool_adapter(
    gateway: ToolGateway,
    *,
    registry: ToolRegistry,
    cancellation: ExecutionCancellation | None = None,
) -> HostToolGatewayAdapter:
    """Bind registry capability metadata to target-loop tool reuse safety."""

    def parallel_safe(call: Mapping[str, Any]) -> bool:
        tool_id = registry.resolve(str(call.get("tool_id") or ""))
        if not registry.has(tool_id):
            return False
        arguments = call.get("arguments")
        arguments = arguments if isinstance(arguments, Mapping) else {}
        if tool_id == "curl_http_probe":
            # The registry marks the tool as potentially mutating because it can
            # issue POST/PUT/PATCH/DELETE. Reuse and parallel safety are call
            # properties, not tool-wide properties: a GET/HEAD without a durable
            # mutation signal is state-neutral and may reuse an exact receipt.
            return bool(
                str(arguments.get("method") or "GET").strip().upper()
                in {"GET", "HEAD"}
                and not durable_mutation_signal(tool_id, arguments)
            )
        spec = registry.get(tool_id)
        return bool(spec.repeatable and not spec.mutates_target_state)

    def normalize_schema_value(value: Any, schema: Mapping[str, Any]) -> Any:
        schema_type = str(schema.get("type") or "").strip().lower()
        if isinstance(value, list):
            item_schema = schema.get("items")
            if isinstance(item_schema, Mapping):
                return [
                    normalize_schema_value(item, item_schema)
                    for item in value
                ]
            return value
        if schema_type == "array" and value is not None:
            item_schema = schema.get("items")
            normalized = (
                normalize_schema_value(value, item_schema)
                if isinstance(item_schema, Mapping)
                else value
            )
            return [normalized]
        if isinstance(value, Mapping):
            properties = schema.get("properties")
            properties = properties if isinstance(properties, Mapping) else {}
            normalized = {
                str(key): (
                    normalize_schema_value(item, properties[str(key)])
                    if str(key) in properties
                    and isinstance(properties[str(key)], Mapping)
                    else item
                )
                for key, item in value.items()
            }
            for key, property_schema in properties.items():
                if (
                    key not in normalized
                    and isinstance(property_schema, Mapping)
                    and "default" in property_schema
                ):
                    normalized[key] = property_schema.get("default")
            if (
                "url" in properties
                and "method" in properties
                and "method" not in normalized
            ):
                normalized["method"] = "GET"
            if (
                "url" in properties
                and "url" not in normalized
                and "target" in normalized
                and isinstance(properties["url"], Mapping)
            ):
                normalized["url"] = normalize_schema_value(
                    normalized.pop("target"),
                    properties["url"],
                )
            return normalized
        if schema_type == "integer" and isinstance(value, str):
            try:
                return int(value.strip())
            except ValueError:
                return value
        if schema_type == "number" and isinstance(value, str):
            try:
                return float(value.strip())
            except ValueError:
                return value
        if schema_type == "boolean" and isinstance(value, str):
            normalized_boolean = value.strip().lower()
            if normalized_boolean in {"true", "false"}:
                return normalized_boolean == "true"
        return value

    def validate_arguments(tool_id: str, arguments: dict[str, Any]) -> None:
        resolved_tool_id = registry.resolve(tool_id)
        if not registry.has(resolved_tool_id):
            return
        schema = registry.parameters_schema(resolved_tool_id)
        normalized = normalize_schema_value(arguments, schema)
        if not isinstance(normalized, dict):
            raise HostTargetAdapterContractError(
                f"tool {resolved_tool_id!r} arguments must be an object"
            )
        arguments.clear()
        arguments.update(normalized)
        errors = sorted(
            Draft202012Validator(schema).iter_errors(arguments),
            key=lambda item: tuple(str(part) for part in item.path),
        )
        if not errors:
            return
        details = "; ".join(
            f"{'/'.join(str(part) for part in error.path) or '<root>'}: {error.message}"
            for error in errors[:6]
        )
        raise HostTargetAdapterContractError(
            f"tool_arguments_schema_invalid:{resolved_tool_id}:{details}"
        )

    def state_mutating(call: Mapping[str, Any]) -> bool:
        """Use the registry's mutation semantics for duplicate suppression."""

        tool_id = registry.resolve(str(call.get("tool_id") or ""))
        if not registry.has(tool_id):
            return True
        arguments = call.get("arguments")
        arguments = arguments if isinstance(arguments, Mapping) else {}
        if tool_id == "curl_http_probe":
            return bool(
                str(arguments.get("method") or "GET").strip().upper()
                not in {"GET", "HEAD"}
                or durable_mutation_signal(tool_id, arguments)
            )
        return bool(registry.get(tool_id).mutates_target_state)

    return HostToolGatewayAdapter(
        gateway,
        cancellation=cancellation,
        parallel_safe=parallel_safe,
        state_mutating=state_mutating,
        argument_validator=validate_arguments,
    )


def build_host_target_prompt_assembler(
    catalog: AgentToolCapabilityCatalog,
    *,
    limit: int = 48,
) -> HostTargetPromptAssembler:
    """Build a run-stable function-tool surface from the capability catalog."""

    rows = (
        *catalog.bootstrap_tools,
        *catalog.callable_tools,
        *(
            item
            for item in catalog.external_mcp_tools
            if item.callable
        ),
    )
    priority_ids = {
        "tool_search",
        "tool_detail",
        "tool_call",
        "resource_read",
        "prompt_get",
        "online_search",
        "run_history_search",
        "skill_search",
        "skill_suggest",
        "skill_chain",
        "skill_load",
        "skill_unload",
        "knowledge_search",
        "agent_spawn",
        "agent_wait",
        "agent_send_message",
        "agent_finish",
    }
    ordered_rows = sorted(
        enumerate(rows),
        key=lambda item: (
            0 if item[1].tool_id in priority_ids else 1,
            item[0],
        ),
    )
    tools: list[dict[str, Any]] = []
    seen: set[str] = set()
    for _index, item in ordered_rows:
        if not item.callable or item.tool_id in seen:
            continue
        seen.add(item.tool_id)
        contract = [
            item.usage_hint or item.notes or item.title,
            f"capabilities={','.join(item.capabilities)}" if item.capabilities else "",
            f"preconditions={','.join(item.preconditions)}" if item.preconditions else "",
            f"evidence={','.join(item.evidence_shapes)}" if item.evidence_shapes else "",
            "mutates_target_state" if item.mutates_target_state else "read_or_context_only",
            f"auth={item.auth_requirement}",
            f"risk={item.risk_level}",
        ]
        schema = dict(item.input_schema)
        schema.setdefault("type", "object")
        schema.setdefault("properties", {})
        tools.append(
            provider_tool_definition(
                tool_id=item.tool_id,
                description=" ".join(part for part in contract if part)[:1800],
                parameters=schema,
            )
        )
        if len(tools) >= max(1, int(limit)):
            break
    return HostTargetPromptAssembler(tools=tuple(tools))


class ControlPlaneEvidenceVerifier:
    """Replay Judge citations through the canonical evidence-ledger authority."""

    def __init__(
        self,
        *,
        read_bytes: Callable[[str], bytes | None] | None = None,
    ) -> None:
        self.read_bytes = read_bytes

    def __call__(
        self,
        verdicts: tuple[dict[str, Any], ...],
        state: HostTargetLoopState,
    ) -> tuple[Iterable[Mapping[str, Any]], Mapping[str, Any]]:
        index: dict[str, dict[str, str]] = {}
        for evidence_id, record in state.evidence_index.items():
            artifact_uri = str(record.get("artifact_uri") or "").strip()
            artifact_hash = str(record.get("artifact_hash") or "").strip()
            if evidence_id and artifact_uri:
                index[evidence_id] = {
                    "artifact_uri": artifact_uri,
                    "artifact_hash": artifact_hash,
                }
        verified, report = verify_judgements(
            verdicts,
            index,
            read_bytes=self.read_bytes,
            # The model may only accept evidence it actually opened.  The
            # proving loop records that read state in evidence_index.
            read_evidence_ids=tuple(
                evidence_id
                for evidence_id, record in state.evidence_index.items()
                if bool(record.get("agent_read"))
            ),
        )
        # Coverage/objective claims summarize the supplied reconnaissance ledger;
        # they do not assert a new target-side effect.  Stage-1 evidence was read
        # by the recon session and is frozen by the handoff, so requiring the Host
        # session to re-open every attached artifact produced endless
        # ``artifact_not_read`` repairs for target_review.  Finding claims keep the
        # read gate in full.  Record integrity and target binding still apply.
        coverage_ids = {
            str(
                item.get("obligation_id")
                or item.get("obligation_ref")
                or item.get("claim_id")
                or ""
            ).strip()
            for item in verdicts
            if isinstance(item, Mapping)
            and str(item.get("claim_kind") or "").strip().lower() == "coverage"
            and str(item.get("status") or item.get("verdict") or "").strip().lower()
            in {"accepted", "confirmed", "validated"}
        }
        coverage_ids.discard("")
        if coverage_ids:
            coverage_input = tuple(
                item
                for item in verdicts
                if isinstance(item, Mapping)
                and str(
                    item.get("obligation_id")
                    or item.get("obligation_ref")
                    or item.get("claim_id")
                    or ""
                ).strip()
                in coverage_ids
            )
            coverage_verified, _coverage_report = verify_judgements(
                coverage_input,
                index,
                read_bytes=self.read_bytes,
                read_evidence_ids=None,
            )
            replacement = {
                str(
                    item.get("obligation_id")
                    or item.get("obligation_ref")
                    or item.get("claim_id")
                    or ""
                ).strip(): dict(item)
                for item in coverage_verified
                if isinstance(item, Mapping)
            }
            verified = tuple(
                replacement.get(
                    str(
                        item.get("obligation_id")
                        or item.get("obligation_ref")
                        or item.get("claim_id")
                        or ""
                    ).strip(),
                    item,
                )
                for item in verified
                if isinstance(item, Mapping)
            )
        evidence_targets = {
            evidence_id: str(
                record.get("target")
                or record.get("url")
                or record.get("endpoint")
                or ""
            )
            for evidence_id, record in state.evidence_index.items()
            if str(
                record.get("target")
                or record.get("url")
                or record.get("endpoint")
                or ""
            ).strip()
        }
        canonical_rows: list[dict[str, Any]] = []
        for item in verified:
            if not isinstance(item, Mapping):
                continue
            row = dict(item)
            obligation_id = str(
                row.get("obligation_id")
                or row.get("obligation_ref")
                or row.get("claim_id")
                or ""
            ).strip()
            obligation = state.obligations.get(obligation_id)
            obligation = obligation if isinstance(obligation, Mapping) else {}
            for target_key, source_key in (
                ("claim_kind", "claim_kind"),
                ("category", "claim_class"),
                ("class", "claim_class"),
                ("target", "target"),
                ("method", "method"),
                ("parameter", "parameter"),
            ):
                if str(row.get(target_key) or "").strip():
                    continue
                value = str(obligation.get(source_key) or "").strip()
                if value:
                    row[target_key] = value
            # Always run the canonical gate.  Conditional canonicalization was
            # the r54 double-truth: a Judge row that omitted its class reached
            # the Host loop as accepted, then the report ledger evaluated the
            # same row with the obligation class and downgraded it.
            canonical_rows.append(
                canonicalize_judgement_item(
                    row,
                    evidence_targets=evidence_targets,
                )
            )
        canonical = tuple(canonical_rows)
        return canonical, report


def build_control_plane_claim_judge(
    provider: HostClaimProvider,
    *,
    read_bytes: Callable[[str], bytes | None] | None = None,
) -> HostClaimJudgeAdapter:
    """Compose an independent model Judge with replay and self-review gates."""

    return HostClaimJudgeAdapter(
        provider,
        evidence_verifier=ControlPlaneEvidenceVerifier(read_bytes=read_bytes),
        self_review_gate=apply_self_review_gate,
    )
