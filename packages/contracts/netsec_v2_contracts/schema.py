from __future__ import annotations

from typing import Any, TypeAlias

from pydantic import BaseModel

from .models import (
    AgentActionCandidate,
    AgentEvent,
    ApprovalDecision,
    Asset,
    AssetAssessmentPackage,
    AssetRelation,
    EvidenceReference,
    HostRunRecord,
    LayeredQuotas,
    PentestHandoff,
    PentestTarget,
    RunIsolation,
    ScopePolicySnapshot,
    TargetBinding,
    WebServiceObservation,
    WebSurface,
)

ContractModelType: TypeAlias = type[BaseModel]

CONTRACT_MODELS: tuple[ContractModelType, ...] = (
    LayeredQuotas,
    ScopePolicySnapshot,
    Asset,
    AssetRelation,
    TargetBinding,
    EvidenceReference,
    WebServiceObservation,
    WebSurface,
    AssetAssessmentPackage,
    PentestTarget,
    RunIsolation,
    PentestHandoff,
    HostRunRecord,
    AgentActionCandidate,
    ApprovalDecision,
    AgentEvent,
)


def contract_model_map() -> dict[str, ContractModelType]:
    return {model.__name__: model for model in CONTRACT_MODELS}


def contract_json_schemas() -> dict[str, dict[str, Any]]:
    return {name: model.model_json_schema() for name, model in contract_model_map().items()}
