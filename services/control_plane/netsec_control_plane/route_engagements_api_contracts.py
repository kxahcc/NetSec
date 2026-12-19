from __future__ import annotations

from typing import Any

from fastapi import Query

from netsec_v2_contracts import (
    ContractViolation,
)

from .api_contracts import (
    ApiContract,
    ApiContractImportRequest,
    ApiContractListResponse,
    plan_api_workorders,
)
from .channel_journal import ChannelAttempt
from .event_emitter import emit_control_plane_event
# NOTE: no names from the wildcard imports are used by this module.




def register_engagement_api_contract_routes(
    app: Any,
    *,
    active_api_contract_store: Any,
    active_channel_journal_store: Any,
    active_store: Any,
) -> None:
    @app.post(
        "/engagements/{engagement_id}/api-contracts:import",
        response_model=ApiContract,
    )
    def import_api_contract(
        engagement_id: str,
        request: ApiContractImportRequest,
    ) -> ApiContract:
        active_store.get_engagement(engagement_id)
        if not request.spec:
            raise ContractViolation("api contract spec is empty")
        contract = active_api_contract_store.create(engagement_id, request)
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="api_contract.imported",
            actor=request.actor_id,
            payload={
                "schema_version": "netsec.api_contract_event/1",
                "contract_id": contract.contract_id,
                "source": contract.source,
                "name": contract.name,
                "base_url": contract.base_url,
                "endpoint_count": len(contract.endpoints),
            },
        )
        return contract
    @app.get(
        "/engagements/{engagement_id}/api-contracts",
        response_model=ApiContractListResponse,
    )
    def list_api_contracts(engagement_id: str) -> ApiContractListResponse:
        active_store.get_engagement(engagement_id)
        contracts = tuple(
            contract.model_dump(mode="json")
            for contract in active_api_contract_store.list(engagement_id)
        )
        return ApiContractListResponse(
            engagement_id=engagement_id,
            contracts=contracts,
            count=len(contracts),
        )
    @app.get(
        "/engagements/{engagement_id}/api-contracts/{contract_id}",
        response_model=ApiContract,
    )
    def get_api_contract(engagement_id: str, contract_id: str) -> ApiContract:
        active_store.get_engagement(engagement_id)
        contract = active_api_contract_store.get(engagement_id, contract_id)
        if contract is None:
            raise ContractViolation("api contract not found")
        return contract
    @app.post(
        "/engagements/{engagement_id}/api-contracts/{contract_id}:plan",
    )
    def plan_api_contract_workorders(
        engagement_id: str,
        contract_id: str,
        actor_id: str = Query(default="agent_worker", min_length=1, max_length=120),
    ) -> dict[str, Any]:
        active_store.get_engagement(engagement_id)
        contract = active_api_contract_store.get(engagement_id, contract_id)
        if contract is None:
            raise ContractViolation("api contract not found")
        workorders = plan_api_workorders(contract)
        projected: list[str] = []
        for order in workorders:
            channel = active_channel_journal_store.ensure(
                engagement_id,
                channel_id=order.url.strip().lower(),
                kind="web",
                label=f"{order.method} {order.path}",
                target=order.url,
                finding_id=order.work_order_id,
                priority=order.priority,  # type: ignore[arg-type]
            )
            active_channel_journal_store.append_attempt(
                engagement_id,
                channel.channel_id,
                ChannelAttempt(
                    attempt_id=f"api_workorder:{order.work_order_id}:planned",
                    tool_id="api_contract_planner",
                    status="completed",
                    summary="; ".join(order.test_plan)[:2000],
                ),
            )
            active_channel_journal_store.set_next_action(
                engagement_id,
                channel.channel_id,
                order.next_action,
            )
            projected.append(channel.channel_id)
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="api_contract.planned",
            actor=actor_id,
            payload={
                "schema_version": "netsec.api_contract_event/1",
                "contract_id": contract_id,
                "work_order_count": len(workorders),
                "channel_ids": projected,
            },
        )
        return {
            "contract_id": contract_id,
            "workorders": [order.model_dump(mode="json") for order in workorders],
            "count": len(workorders),
            "channel_ids": projected,
        }
