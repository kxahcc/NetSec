from __future__ import annotations

from fastapi import Query
from .operator_intake import (
    OperatorIntakePlan,
    OperatorIntakeRequest,
)

from typing import Any
from .app_helpers import (
    _build_operator_intake_plan_for_control_plane,
)
from .app_models import (
    AgentModelStreamTailResponse,
)



def register_operator_intake_routes(
    app: Any,
    *,
    _model_stream_tail: Any,
    active_knowledge_catalog_store: Any,
    active_model_config_store: Any,
    active_skill_registry: Any,
    cache_operator_intake_plan: Any,
    model_stream_lock: Any,
    model_stream_store: Any,
) -> None:
    @app.post("/operator-intake:plan", response_model=OperatorIntakePlan)
    def plan_operator_intake(request: OperatorIntakeRequest) -> OperatorIntakePlan:
        plan = _build_operator_intake_plan_for_control_plane(
            request,
            model_config_store=active_model_config_store,
            skill_registry=active_skill_registry,
            knowledge_catalog_store=active_knowledge_catalog_store,
            stream_id=request.stream_id,
            stream_store=model_stream_store,
            stream_lock=model_stream_lock,
        )
        cache_operator_intake_plan(request, plan)
        return plan
    @app.get("/operator-intake:plan/stream", response_model=AgentModelStreamTailResponse)
    def tail_operator_intake_plan_stream(
        stream_id: str = Query(default="", min_length=1, max_length=160),
        after: int = Query(default=0, ge=0),
    ) -> AgentModelStreamTailResponse:
        tail = _model_stream_tail(f"intake:{stream_id}", after)
        return AgentModelStreamTailResponse(
            engagement_id="",
            task_id="",
            execution_id=stream_id,
            turn_index=tail["turn_index"],
            after=after,
            seq=tail["seq"],
            text=tail["text"],
            done=tail["done"],
        )
