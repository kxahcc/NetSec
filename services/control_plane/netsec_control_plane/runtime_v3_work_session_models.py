"""Runtime V3 WorkSession contracts separate from project read-model types."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import Field, field_validator, model_validator
from netsec_runtime_v3_contracts import MAX_TASK_OBJECTIVE_CHARS

from .runtime_v3_product_base import ProductModel, utc_now
from .runtime_v3_work_session_execution_models import WorkSessionExecutionDefaults


WORK_SESSION_SCHEMA_VERSION = "netsec.runtime_v3_work_session/1"
WORK_SESSION_RUN_LINK_SCHEMA_VERSION = "netsec.runtime_v3_work_session_run_link/1"


def _normalize_ids(values: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(sorted({str(item).strip() for item in values if str(item).strip()}))


class WorkSessionKind(StrEnum):
    AGENT_CHAT = "agent_chat"
    PROFESSIONAL_TASK = "professional_task"


class WorkSessionStatus(StrEnum):
    OPEN = "open"
    ARCHIVED = "archived"


class WorkSessionDeliveryContract(ProductModel):
    task_type: str = Field(default="general", max_length=80)
    verification_mode: Literal[
        "report", "flag", "evaluator", "trace", "repair"
    ] = "report"
    evaluator_required: bool = False
    adapter_id: str = Field(default="", max_length=160)
    preset_id: str = Field(default="", max_length=160)
    target_context: Literal["lab", "live", "competition"] = "lab"
    continuity_mode: Literal["single_run", "sustained"] = "single_run"
    environment_profile: str = Field(default="", max_length=160)
    capability_packs: tuple[str, ...] = Field(default_factory=tuple)
    task_package: str = Field(default="", max_length=160)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("capability_packs", mode="before")
    @classmethod
    def normalize_packs(cls, value: Any) -> tuple[str, ...]:
        if value is None:
            return ()
        return _normalize_ids(tuple(value))

    @model_validator(mode="after")
    def validate_evaluator_delivery(self) -> WorkSessionDeliveryContract:
        if self.verification_mode == "evaluator" and not self.adapter_id:
            raise ValueError("evaluator delivery requires an adapter_id")
        if self.evaluator_required and not self.adapter_id:
            raise ValueError("evaluator_required delivery requires an adapter_id")
        if self.verification_mode == "evaluator" and not self.evaluator_required:
            raise ValueError("evaluator delivery requires evaluator_required=true")
        if self.evaluator_required and self.verification_mode != "evaluator":
            raise ValueError("evaluator_required requires verification_mode=evaluator")
        return self


class WorkSessionCreateRequest(ProductModel):
    project_id: str = Field(default="", max_length=200)
    kind: WorkSessionKind
    title: str = Field(min_length=1, max_length=200)
    objective: str = Field(default="", max_length=MAX_TASK_OBJECTIVE_CHARS)
    delivery_contract: WorkSessionDeliveryContract | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    execution_defaults: WorkSessionExecutionDefaults = Field(
        default_factory=WorkSessionExecutionDefaults
    )
    created_by: str = Field(default="operator", min_length=1, max_length=160)

    @model_validator(mode="after")
    def validate_kind_requirements(self) -> WorkSessionCreateRequest:
        if self.kind is WorkSessionKind.PROFESSIONAL_TASK:
            if not self.project_id:
                raise ValueError("professional_task requires an existing project_id")
            if not self.objective.strip():
                raise ValueError("professional_task requires an objective")
            if self.delivery_contract is None:
                raise ValueError("professional_task requires a delivery_contract")
        elif self.delivery_contract is not None:
            raise ValueError("agent_chat does not own a professional delivery_contract")
        return self

    @field_validator("title", mode="before")
    @classmethod
    def normalize_title(cls, value: Any) -> str:
        title = str(value or "").strip()
        if not title:
            raise ValueError("work session title must not be blank")
        return title


class ProjectWorkSessionCreateRequest(ProductModel):
    kind: WorkSessionKind
    title: str = Field(min_length=1, max_length=200)
    objective: str = Field(default="", max_length=MAX_TASK_OBJECTIVE_CHARS)
    delivery_contract: WorkSessionDeliveryContract | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    execution_defaults: WorkSessionExecutionDefaults = Field(
        default_factory=WorkSessionExecutionDefaults
    )

    @model_validator(mode="after")
    def validate_kind_requirements(self) -> ProjectWorkSessionCreateRequest:
        if self.kind is WorkSessionKind.PROFESSIONAL_TASK:
            if not self.objective.strip():
                raise ValueError("professional_task requires an objective")
            if self.delivery_contract is None:
                raise ValueError("professional_task requires a delivery_contract")
        elif self.delivery_contract is not None:
            raise ValueError("agent_chat does not own a professional delivery_contract")
        return self

    @field_validator("title", mode="before")
    @classmethod
    def normalize_title(cls, value: Any) -> str:
        title = str(value or "").strip()
        if not title:
            raise ValueError("work session title must not be blank")
        return title


class WorkSessionUpdateRequest(ProductModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    objective: str | None = Field(default=None, max_length=MAX_TASK_OBJECTIVE_CHARS)
    delivery_contract: WorkSessionDeliveryContract | None = None
    metadata: dict[str, Any] | None = None
    execution_defaults: WorkSessionExecutionDefaults | None = None
    actor_id: str = Field(default="operator", min_length=1, max_length=160)

    @field_validator("title", mode="before")
    @classmethod
    def normalize_title(cls, value: Any) -> str | None:
        if value is None:
            return None
        title = str(value).strip()
        if not title:
            raise ValueError("work session title must not be blank")
        return title


class WorkSessionVersion(ProductModel):
    version: int = Field(ge=1)
    title: str
    objective: str = ""
    delivery_contract: WorkSessionDeliveryContract | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    execution_defaults: WorkSessionExecutionDefaults = Field(
        default_factory=WorkSessionExecutionDefaults
    )
    created_by: str = "operator"
    created_at: datetime = Field(default_factory=utc_now)
    config_snapshot_id: str = ""


class WorkSessionRecord(ProductModel):
    schema_version: Literal["netsec.runtime_v3_work_session/1"] = (
        WORK_SESSION_SCHEMA_VERSION
    )
    work_session_id: str
    project_id: str = ""
    kind: WorkSessionKind
    title: str
    status: WorkSessionStatus = WorkSessionStatus.OPEN
    current_version: int = Field(ge=1)
    objective: str = ""
    delivery_contract: WorkSessionDeliveryContract | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    execution_defaults: WorkSessionExecutionDefaults = Field(
        default_factory=WorkSessionExecutionDefaults
    )
    created_by: str = "operator"
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)
    last_run_id: str = ""
    last_run_status: str = ""
    last_run_at: datetime | None = None


class WorkSessionRunLink(ProductModel):
    schema_version: Literal[
        "netsec.runtime_v3_work_session_run_link/1"
    ] = WORK_SESSION_RUN_LINK_SCHEMA_VERSION
    work_session_id: str
    run_id: str
    project_id: str
    source_kind: str = "agent_chat"
    work_session_version: int = Field(ge=1)
    config_snapshot_id: str = ""
    created_at: datetime = Field(default_factory=utc_now)
