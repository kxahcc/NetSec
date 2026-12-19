from __future__ import annotations

from typing import Any, TypeAlias

from pydantic import BaseModel

from .models import (
    ActionRequest,
    AgentGraphRunRecord,
    AgentActionCandidate,
    AgentEvent,
    ApprovalDecision,
    Asset,
    AssetAssessmentPackage,
    AssetRelation,
    BenchmarkObjectiveAdapter,
    ConversationRecord,
    EvidenceReference,
    HostRunRecord,
    LayeredQuotas,
    Mission,
    PentestHandoff,
    PentestTarget,
    RunIsolation,
    ScopePolicySnapshot,
    TargetBinding,
    ToolArtifactReference,
    ToolResourceReadHint,
    ToolResourceReadMatch,
    ToolResourceReadRequest,
    ToolResourceReadResponse,
    ToolResultContextPolicy,
    ToolResultEnvelope,
    WebServiceObservation,
    WebSurface,
)

ContractModelType: TypeAlias = type[BaseModel]

CONTRACT_MODELS: tuple[ContractModelType, ...] = (
    LayeredQuotas,
    ScopePolicySnapshot,
    BenchmarkObjectiveAdapter,
    Asset,
    AssetRelation,
    TargetBinding,
    EvidenceReference,
    ToolArtifactReference,
    ToolResourceReadHint,
    ToolResourceReadRequest,
    ToolResourceReadMatch,
    ToolResourceReadResponse,
    ToolResultContextPolicy,
    ToolResultEnvelope,
    WebServiceObservation,
    WebSurface,
    AssetAssessmentPackage,
    PentestTarget,
    RunIsolation,
    PentestHandoff,
    HostRunRecord,
    Mission,
    ConversationRecord,
    AgentGraphRunRecord,
    ActionRequest,
    AgentActionCandidate,
    ApprovalDecision,
    AgentEvent,
)


def contract_model_map() -> dict[str, ContractModelType]:
    return {model.__name__: model for model in CONTRACT_MODELS}


def contract_json_schemas() -> dict[str, dict[str, Any]]:
    return {name: model.model_json_schema() for name, model in contract_model_map().items()}
