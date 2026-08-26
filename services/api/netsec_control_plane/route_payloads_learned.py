from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any
from netsec_v2_contracts import (
    ContractViolation,
)
from .payload_generator import (
    PayloadLearnRequest,
    _learned_entry_id,
    _load_payload_library,
    _merge_into_payload_library,
    _read_learned_payloads,
    _write_learned_payloads,
)


from .app_helpers import *  # noqa: F403,F405
from .app_models import *  # noqa: F403,F405


def register_payloads_learned_routes(
    app: Any,
    *,
    _require_admin: Any,
) -> None:
    @app.get("/payloads:learned")
    def list_learned_payloads() -> dict[str, Any]:
        _require_admin()
        entries = list(_read_learned_payloads())
        # Reviewed baseline payloads appear as approved entries in the same
        # governance list; learned (approved) entries win over baseline rows.
        approved_seen: set[tuple[str, str]] = set()
        for entry in entries:
            if str(entry.get("status") or "") != "approved":
                continue
            approved_seen.add(
                (str(entry.get("payload_class") or ""), str(entry.get("value") or ""))
            )
        for payload_class, items in _load_payload_library().items():
            for name, value, _source in items:
                if (payload_class, value) in approved_seen:
                    continue
                entries.append(
                    {
                        "entry_id": "baseline-"
                        + hashlib.sha256(f"payload:{payload_class}:{value}".encode()).hexdigest()[:16],
                        "payload_class": payload_class,
                        "name": name,
                        "value": value,
                        "source": "baseline",
                        "status": "approved",
                        "learned_at": "",
                    }
                )
        return {"entries": entries, "count": len(entries)}
    @app.post("/payloads:learned")
    def submit_learned_payload(request: PayloadLearnRequest) -> dict[str, Any]:
        _require_admin()
        value = str(request.value or "")
        payload_class = str(request.payload_class or "")
        if not value or not payload_class:
            raise ContractViolation("payload value and payload_class are required")
        entries = _read_learned_payloads()
        entry_id = _learned_entry_id(payload_class, value)
        if any(e.get("entry_id") == entry_id for e in entries):
            raise ContractViolation("this payload is already a learned candidate")
        entries.append(
            {
                "entry_id": entry_id,
                "payload_class": payload_class,
                "name": str(request.name or f"learned-{payload_class}"),
                "value": value,
                "source": str(request.source or "operator"),
                "status": "candidate",
                "learned_at": datetime.now(timezone.utc).isoformat(),
            }
        )
        _write_learned_payloads(entries)
        return {"entry_id": entry_id, "status": "candidate"}
    @app.post("/payloads:learned/{entry_id}:approve")
    def approve_learned_payload(entry_id: str) -> dict[str, Any]:
        _require_admin()
        entries = _read_learned_payloads()
        target = next((e for e in entries if e.get("entry_id") == entry_id), None)
        if target is None:
            raise ContractViolation(f"unknown learned payload {entry_id}")
        if str(target.get("status") or "") != "approved":
            _merge_into_payload_library(
                str(target.get("payload_class") or ""),
                [{"name": str(target.get("name") or "learned"), "value": str(target.get("value") or "")}],
            )
            target["status"] = "approved"
            target["reviewed_at"] = datetime.now(timezone.utc).isoformat()
            target["reviewed_by"] = "operator"
            _write_learned_payloads(entries)
        return {"entry_id": entry_id, "status": "approved", "baseline": "configs/payload-library.json"}
    @app.post("/payloads:learned/{entry_id}:reject")
    def reject_learned_payload(entry_id: str) -> dict[str, Any]:
        _require_admin()
        entries = _read_learned_payloads()
        if not any(e.get("entry_id") == entry_id for e in entries):
            raise ContractViolation(f"unknown learned payload {entry_id}")
        entries = [e for e in entries if e.get("entry_id") != entry_id]
        _write_learned_payloads(entries)
        return {"entry_id": entry_id, "status": "rejected"}
