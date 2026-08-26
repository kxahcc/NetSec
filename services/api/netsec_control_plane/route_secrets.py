"""/secrets route group (extracted from app.py create_app, 1A-4-3 pilot)."""

from __future__ import annotations

from typing import Any

from netsec_v2_contracts import ContractViolation


def register_secrets_routes(
    app: Any,
    *,
    active_secret_store: Any,
    _require_admin: Any,
    _audit_governance: Any,
) -> None:
    @app.get("/secrets")
    def list_secrets() -> dict[str, Any]:
        _require_admin()
        return {"secrets": list(active_secret_store.list_names())}
    @app.put("/secrets/{name}")
    def set_secret(name: str, request: dict[str, Any]) -> dict[str, Any]:
        _require_admin()
        value = str(request.get("value") or "")
        if not value:
            raise ContractViolation("secret value is required")
        active_secret_store.set_secret(name, value)
        _audit_governance(
            "secret.updated",
            {"name": name, "encrypted": True},
            actor=str(request.get("actor_id") or "operator"),
        )
        return {"name": name, "encrypted": True}
    @app.delete("/secrets/{name}")
    def delete_secret(name: str) -> dict[str, Any]:
        _require_admin()
        deleted = active_secret_store.delete(name)
        _audit_governance("secret.deleted", {"name": name})
        return {"name": name, "deleted": deleted}
    @app.post("/secrets:rotate")
    def rotate_secrets() -> dict[str, Any]:
        _require_admin()
        result = active_secret_store.rotate()
        _audit_governance("secret.rotated", result)
        return result
