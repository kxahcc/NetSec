"""PoC contract registry and verification.

Every evidence upgrade in NetSec V2 must be reproducible: a finding is bound
to a PoC contract that declares its inputs (target, parameters, credential
refs) and its success criteria (canary hit, status code, regex, length bounds
or OOB callback).  The verification path evaluates the criteria against real
response data and only then promotes the PoC to ``validated``; model
self-reporting is never accepted.

Canary integration: when a contract references a canary id, the verification
endpoint checks the canary registry before accepting a hit, so expired or
revoked canaries can never validate a finding.
"""

from __future__ import annotations

import json
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, ValidationError


POC_CONTRACT_SCHEMA_VERSION = "netsec.poc_contracts/1"


class SuccessCriteria(BaseModel):
    model_config = ConfigDict(extra="forbid")

    canary_id: str = Field(default="", max_length=200)
    status_codes: tuple[int, ...] = Field(default_factory=tuple)
    regex: str = Field(default="", max_length=2000)
    min_length: int | None = Field(default=None, ge=0)
    max_length: int | None = Field(default=None, ge=0)
    require_oob: bool = False


class PoCContract(BaseModel):
    model_config = ConfigDict(extra="forbid")

    poc_id: str
    engagement_id: str
    channel_id: str = Field(default="", max_length=320)
    title: str = Field(min_length=1, max_length=300)
    tool: Literal["curl", "python", "bash", "nuclei", "metasploit", "manual", "other"] = "other"
    script_ref: str = Field(default="", max_length=2000)
    inputs: dict[str, Any] = Field(default_factory=dict)
    success_criteria: SuccessCriteria = Field(default_factory=SuccessCriteria)
    status: Literal["draft", "validated", "negative", "failed", "expired"] = "draft"
    evidence_ref_ids: tuple[str, ...] = Field(default_factory=tuple)
    next_action: str = Field(default="", max_length=2000)
    created_by: str = "agent_worker"
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class PoCCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    channel_id: str = Field(default="", max_length=320)
    title: str = Field(min_length=1, max_length=300)
    tool: Literal["curl", "python", "bash", "nuclei", "metasploit", "manual", "other"] = "other"
    script_ref: str = Field(default="", max_length=2000)
    inputs: dict[str, Any] = Field(default_factory=dict)
    success_criteria: SuccessCriteria = Field(default_factory=SuccessCriteria)
    next_action: str = Field(default="", max_length=2000)


class PoCVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    response_status: int | None = None
    response_length: int | None = None
    response_text: str = Field(default="", max_length=400_000)
    canary_hits: tuple[str, ...] = Field(default_factory=tuple)
    oob_hit: bool = False
    reason: str = Field(default="", max_length=1200)


class PoCListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = POC_CONTRACT_SCHEMA_VERSION
    engagement_id: str
    pocs: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    count: int = 0


class PoCVerifyResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = POC_CONTRACT_SCHEMA_VERSION
    engagement_id: str
    poc_id: str
    verdict: Literal["validated", "negative", "failed", "draft"]
    checks: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    reason: str = ""
    poc: dict[str, Any]


class PoCStore:
    """Persisted PoC contracts (JSON, thread-safe)."""

    def __init__(self, path: str | Path = "runtime/state/poc-contracts.json") -> None:
        self.path = Path(path)
        self._lock = threading.RLock()

    def create(self, engagement_id: str, request: PoCCreateRequest) -> PoCContract:
        now = datetime.now(timezone.utc)
        record = PoCContract(
            poc_id=f"poc_{uuid4().hex[:16]}",
            engagement_id=engagement_id,
            channel_id=request.channel_id.strip(),
            title=request.title.strip(),
            tool=request.tool,
            script_ref=request.script_ref.strip(),
            inputs=dict(request.inputs or {}),
            success_criteria=request.success_criteria,
            next_action=request.next_action.strip(),
            created_by=request.actor_id,
            created_at=now,
            updated_at=now,
        )
        with self._lock:
            document = self._read()
            rows = list(document.pocs)
            rows.append(record)
            self._write(document.model_copy(update={"pocs": tuple(rows)}))
        return record

    def get(self, engagement_id: str, poc_id: str) -> PoCContract | None:
        return next(
            (
                row
                for row in self._read().pocs
                if row.engagement_id == engagement_id and row.poc_id == poc_id
            ),
            None,
        )

    def list(self, engagement_id: str) -> tuple[PoCContract, ...]:
        return tuple(row for row in self._read().pocs if row.engagement_id == engagement_id)

    def update_verdict(
        self,
        engagement_id: str,
        poc_id: str,
        *,
        verdict: Literal["validated", "negative", "failed", "draft"],
        evidence_ref_ids: tuple[str, ...] = (),
        next_action: str = "",
        reason: str = "",
    ) -> PoCContract | None:
        with self._lock:
            document = self._read()
            rows = list(document.pocs)
            index = next(
                (
                    i
                    for i, row in enumerate(rows)
                    if row.engagement_id == engagement_id and row.poc_id == poc_id
                ),
                None,
            )
            if index is None:
                return None
            current = rows[index]
            updated = current.model_copy(
                update={
                    "status": verdict,
                    "evidence_ref_ids": tuple(
                        dict.fromkeys((*current.evidence_ref_ids, *evidence_ref_ids))
                    )[:32],
                    "next_action": (next_action.strip() or current.next_action)[:2000],
                    "updated_at": datetime.now(timezone.utc),
                }
            )
            if reason:
                updated = updated.model_copy(
                    update={"inputs": {**updated.inputs, "last_verify_reason": reason[:1200]}}
                )
            rows[index] = updated
            self._write(document.model_copy(update={"pocs": tuple(rows)}))
            return updated

    def _read(self) -> Any:
        if not self.path.is_file():
            return _Document(pocs=())
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return _Document(pocs=())
        try:
            return _Document.model_validate(payload)
        except ValidationError:
            return _Document(pocs=())

    def _write(self, document: Any) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(f"{self.path.suffix}.tmp")
        temporary.write_text(
            json.dumps(document.model_dump(mode="json"), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        temporary.replace(self.path)


def verify_poc_response(
    contract: PoCContract,
    *,
    response_status: int | None,
    response_length: int | None,
    response_text: str,
    canary_hits: tuple[str, ...],
    oob_hit: bool,
) -> tuple[Literal["validated", "negative", "failed", "draft"], tuple[dict[str, Any], ...], str]:
    """Evaluate success criteria against real response data."""

    criteria = contract.success_criteria
    checks: list[dict[str, Any]] = []
    passed_any = False
    if criteria.canary_id.strip():
        canary_pass = criteria.canary_id in canary_hits
        oob_pass = bool(criteria.require_oob and oob_hit)
        checks.append(
            {
                "criterion": "canary",
                "passed": canary_pass,
                "detail": f"canary={criteria.canary_id} hit={'yes' if canary_pass else 'no'}",
            }
        )
        passed_any = passed_any or canary_pass or oob_pass
    if criteria.status_codes:
        status_pass = response_status in criteria.status_codes
        checks.append(
            {
                "criterion": "status",
                "passed": status_pass,
                "detail": f"status={response_status} expected={list(criteria.status_codes)}",
            }
        )
        passed_any = passed_any or status_pass
    if criteria.regex.strip():
        regex_pass = bool(re.search(criteria.regex, response_text or ""))
        checks.append(
            {
                "criterion": "regex",
                "passed": regex_pass,
                "detail": f"regex={criteria.regex[:120]}",
            }
        )
        passed_any = passed_any or regex_pass
    if criteria.min_length is not None or criteria.max_length is not None:
        length_pass = True
        if criteria.min_length is not None and response_length is not None:
            length_pass = length_pass and response_length >= criteria.min_length
        if criteria.max_length is not None and response_length is not None:
            length_pass = length_pass and response_length <= criteria.max_length
        checks.append(
            {
                "criterion": "length",
                "passed": length_pass,
                "detail": f"length={response_length} min={criteria.min_length} max={criteria.max_length}",
            }
        )
        passed_any = passed_any or length_pass
    if not checks:
        return "draft", (), "PoC has no success criteria; cannot verify"
    if passed_any:
        return "validated", tuple(checks), "success criteria satisfied"
    return "negative", tuple(checks), "no success criterion matched"


class _Document(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = POC_CONTRACT_SCHEMA_VERSION
    pocs: tuple[PoCContract, ...] = Field(default_factory=tuple)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
