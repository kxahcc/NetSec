from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

from netsec_v2_contracts import (
    ContractViolation,
)
from .stage_gates import (
    StageGateEvaluateRequest,
    StageGateListResponse,
    StageGateResult,
    evaluate_stage_gate,
)

from typing import Any
# NOTE: no names from the wildcard imports are used by this module.



def register_engagement_stage_gate_routes(
    app: Any,
    *,
    active_capability_telemetry_store: Any,
    active_stage_gate_store: Any,
    active_store: Any,
) -> None:
    @app.post(
        "/engagements/{engagement_id}/stage-gates:evaluate",
        response_model=StageGateResult,
    )
    def evaluate_stage_gate_endpoint(
        engagement_id: str,
        request: StageGateEvaluateRequest,
    ) -> StageGateResult:
        active_store.get_engagement(engagement_id)
        state = {**request.state, "engagement_id": engagement_id}
        result = evaluate_stage_gate(request.stage, state)
        result = result.model_copy(update={"engagement_id": engagement_id})
        active_stage_gate_store.record(engagement_id, request, result)
        try:
            active_capability_telemetry_store.record_stage_gate(
                engagement_id,
                stage=result.stage,
                passed=result.passed,
                blocker=result.blocker,
            )
        except Exception:  # noqa: BLE001 - stage-gate event commit is best-effort.
            pass
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="stage_gate.evaluated",
            actor=request.actor_id,
            payload={
                "schema_version": "netsec.stage_gate_event/1",
                "stage": result.stage,
                "passed": result.passed,
                "blocker": result.blocker,
            },
        )
        return result
    @app.get(
        "/engagements/{engagement_id}/stage-gates",
        response_model=StageGateListResponse,
    )
    def list_stage_gates(engagement_id: str) -> StageGateListResponse:
        active_store.get_engagement(engagement_id)
        results = tuple(
            result.model_dump(mode="json")
            for result in active_stage_gate_store.list(engagement_id)
        )
        return StageGateListResponse(
            engagement_id=engagement_id,
            results=results,
            count=len(results),
        )
    @app.get(
        "/engagements/{engagement_id}/stage-gates/{stage}",
        response_model=StageGateResult,
    )
    def get_stage_gate_latest(
        engagement_id: str,
        stage: str,
    ) -> StageGateResult:
        active_store.get_engagement(engagement_id)
        result = active_stage_gate_store.latest_for_stage(
            engagement_id,
            stage=stage,  # type: ignore[arg-type]
        )
        if result is None:
            raise ContractViolation("stage gate result not found")
        return result
