"""API contract import (OpenAPI/Swagger/Postman) -> endpoint matrix.

When the agent discovers an API spec (``/swagger``, ``/openapi.json``, a
Postman export), the contract is parsed into a bounded endpoint matrix.  Each
endpoint carries method, path, security and parameter hints so the validation
phase can plan per-endpoint tests (auth, IDOR, injection, mass assignment).
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, ValidationError


API_CONTRACT_SCHEMA_VERSION = "netsec.api_contracts/1"
MAX_ENDPOINTS_PER_CONTRACT = 500

HttpMethod = Literal["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"]


class ApiEndpoint(BaseModel):
    model_config = ConfigDict(extra="forbid")

    method: HttpMethod
    path: str
    operation_id: str = Field(default="", max_length=300)
    summary: str = Field(default="", max_length=500)
    requires_auth: bool = False
    parameters: tuple[str, ...] = Field(default_factory=tuple)
    has_body: bool = False

    def key(self) -> str:
        return f"{self.method} {self.path}"


class ApiContract(BaseModel):
    model_config = ConfigDict(extra="forbid")

    contract_id: str
    engagement_id: str
    source: Literal["openapi", "swagger", "postman"] = "openapi"
    name: str = Field(default="", max_length=300)
    base_url: str = Field(default="", max_length=2048)
    endpoints: tuple[ApiEndpoint, ...] = Field(default_factory=tuple)
    created_by: str = "agent_worker"
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ApiContractImportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    source: Literal["openapi", "swagger", "postman"] = "openapi"
    name: str = Field(default="", max_length=300)
    base_url: str = Field(default="", max_length=2048)
    spec: dict[str, Any] = Field(default_factory=dict)


class ApiContractListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = API_CONTRACT_SCHEMA_VERSION
    engagement_id: str
    contracts: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    count: int = 0


class ApiWorkOrder(BaseModel):
    model_config = ConfigDict(extra="forbid")

    work_order_id: str
    contract_id: str
    method: HttpMethod
    path: str
    url: str = Field(default="", max_length=2048)
    requires_auth: bool = False
    parameters: tuple[str, ...] = Field(default_factory=tuple)
    has_body: bool = False
    test_plan: tuple[str, ...] = Field(default_factory=tuple)
    priority: str = "medium"
    next_action: str = Field(default="", max_length=1200)


class ApiContractStore:
    """Persisted API contracts (JSON, thread-safe)."""

    def __init__(self, path: str | Path = "runtime/state/api-contracts.json") -> None:
        self.path = Path(path)
        self._lock = threading.RLock()

    def create(self, engagement_id: str, request: ApiContractImportRequest) -> ApiContract:
        endpoints = (
            parse_openapi_spec(request.spec, base_url=request.base_url)
            if request.source in {"openapi", "swagger"}
            else parse_postman_collection(request.spec, base_url=request.base_url)
        )
        contract = ApiContract(
            contract_id=f"api_contract_{uuid4().hex[:16]}",
            engagement_id=engagement_id,
            source=request.source,
            name=request.name.strip() or "imported-api",
            base_url=request.base_url.strip(),
            endpoints=endpoints,
            created_by=request.actor_id,
        )
        with self._lock:
            document = self._read()
            rows = list(document.contracts)
            rows.append(contract)
            self._write(document.model_copy(update={"contracts": tuple(rows[-200:])}))
        return contract

    def list(self, engagement_id: str) -> tuple[ApiContract, ...]:
        return tuple(
            row for row in self._read().contracts if row.engagement_id == engagement_id
        )

    def get(self, engagement_id: str, contract_id: str) -> ApiContract | None:
        return next(
            (
                row
                for row in self._read().contracts
                if row.engagement_id == engagement_id and row.contract_id == contract_id
            ),
            None,
        )

    def _read(self) -> Any:
        if not self.path.is_file():
            return _Document(contracts=())
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return _Document(contracts=())
        try:
            return _Document.model_validate(payload)
        except ValidationError:
            return _Document(contracts=())

    def _write(self, document: Any) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(f"{self.path.suffix}.tmp")
        temporary.write_text(
            json.dumps(document.model_dump(mode="json"), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        for attempt in (1, 2, 3):
            try:
                temporary.replace(self.path)
                return
            except PermissionError:
                if attempt == 3:
                    raise
                import time

                time.sleep(0.05)


def parse_openapi_spec(spec: dict[str, Any], *, base_url: str = "") -> tuple[ApiEndpoint, ...]:
    """Parse OpenAPI/Swagger paths into a bounded endpoint matrix."""

    spec = spec or {}
    paths = spec.get("paths") if isinstance(spec.get("paths"), dict) else {}
    global_security = spec.get("security")
    endpoints: list[ApiEndpoint] = []
    for path, item in paths.items():
        if not isinstance(item, dict):
            continue
        path_parameters = tuple(
            str(param.get("name") or "")
            for param in (item.get("parameters") or ())
            if isinstance(param, dict) and str(param.get("name") or "")
        )
        for method in ("get", "post", "put", "patch", "delete", "options", "head"):
            operation = item.get(method)
            if not isinstance(operation, dict):
                continue
            operation_parameters = path_parameters + tuple(
                str(param.get("name") or "")
                for param in (operation.get("parameters") or ())
                if isinstance(param, dict) and str(param.get("name") or "")
            )
            security = operation.get("security", global_security)
            endpoints.append(
                ApiEndpoint(
                    method=method.upper(),  # type: ignore[arg-type]
                    path=str(path),
                    operation_id=str(operation.get("operationId") or ""),
                    summary=str(operation.get("summary") or operation.get("description") or "")[:500],
                    requires_auth=bool(security),
                    parameters=tuple(dict.fromkeys(operation_parameters))[:32],
                    has_body=bool(operation.get("requestBody")),
                )
            )
            if len(endpoints) >= MAX_ENDPOINTS_PER_CONTRACT:
                return tuple(endpoints)
    return tuple(endpoints)


def parse_postman_collection(collection: dict[str, Any], *, base_url: str = "") -> tuple[ApiEndpoint, ...]:
    """Parse a Postman collection export into endpoints (recursive items)."""

    endpoints: list[ApiEndpoint] = []

    def walk(items: Any) -> None:
        if not isinstance(items, list):
            return
        for item in items:
            if not isinstance(item, dict):
                continue
            if isinstance(item.get("item"), list):
                walk(item["item"])
                continue
            request = item.get("request")
            if not isinstance(request, dict):
                continue
            method = str(request.get("method") or "GET").upper()
            path = _postman_url_path(request.get("url"))
            if method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"}:
                continue
            endpoints.append(
                ApiEndpoint(
                    method=method,  # type: ignore[arg-type]
                    path=path,
                    operation_id=str(item.get("name") or ""),
                    summary=str(item.get("name") or "")[:500],
                    requires_auth=False,
                    parameters=(),
                    has_body=bool(request.get("body")),
                )
            )
            if len(endpoints) >= MAX_ENDPOINTS_PER_CONTRACT:
                return

    walk((collection or {}).get("item"))
    return tuple(endpoints)


def _postman_url_path(url: Any) -> str:
    if isinstance(url, str):
        try:
            from urllib.parse import urlparse

            parsed = urlparse(url)
            return parsed.path or "/"
        except ValueError:
            return url[:500]
    if isinstance(url, dict):
        raw = str(url.get("raw") or "")
        try:
            from urllib.parse import urlparse

            parsed = urlparse(raw)
            return parsed.path or "/"
        except ValueError:
            return raw[:500]
    return "/"


def plan_api_workorders(contract: ApiContract) -> tuple[ApiWorkOrder, ...]:
    """Turn a contract's endpoint matrix into per-endpoint validation plans.

    Each endpoint becomes a channel work order with an explicit test plan
    (existence -> auth/access -> injection/IDOR/mass-assignment depending on
    parameters and body).  The work orders are projected into the channel
    journal so Repeater/Intruder/PoC validation can be planned per endpoint.
    """

    workorders: list[ApiWorkOrder] = []
    base = (contract.base_url or "").rstrip("/")
    for endpoint in contract.endpoints:
        url = f"{base}{endpoint.path}" if base else endpoint.path
        plan: list[str] = ["existence:http_replay"]
        priority = "medium"
        if endpoint.requires_auth:
            plan.append("auth:session_reuse")
            plan.append("auth:bypass_probe")
            priority = "high"
        has_injectable_body = endpoint.has_body and endpoint.method in {"POST", "PUT", "PATCH"}
        if has_injectable_body:
            plan.extend(
                [
                    "injection:sql",
                    "injection:command",
                    "injection:ssti",
                    "mass_assignment",
                ]
            )
            priority = "high"
        idor_like = any(
            name.lower() in {"id", "uid", "user_id", "object_id", "file_id", "order_id"}
            for name in endpoint.parameters
        )
        if idor_like:
            plan.append("access_control:idor")
        if endpoint.parameters:
            plan.append("injection:parameter_fuzz")
            if endpoint.method in {"GET", "POST"}:
                plan.append("access_control:parameter_pollution")
        if endpoint.method == "GET":
            plan.append("info:method_behavior")
        workorders.append(
            ApiWorkOrder(
                work_order_id=(
                    f"wo_{contract.contract_id}_"
                    f"{endpoint.method}_{endpoint.path.strip('/').replace('/', '_').replace('{', '').replace('}', '')}"
                ),
                contract_id=contract.contract_id,
                method=endpoint.method,
                path=endpoint.path,
                url=url,
                requires_auth=endpoint.requires_auth,
                parameters=endpoint.parameters,
                has_body=endpoint.has_body,
                test_plan=tuple(dict.fromkeys(plan)),
                priority=priority,
                next_action=(
                    "; ".join(dict.fromkeys(plan))
                    + " -> validate with http_replay/http_intruder and PoC contract"
                )[:1200],
            )
        )
    return tuple(workorders)


class _Document(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = API_CONTRACT_SCHEMA_VERSION
    contracts: tuple[ApiContract, ...] = Field(default_factory=tuple)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
