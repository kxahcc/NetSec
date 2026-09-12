"""/secrets route group (extracted from app.py create_app, 1A-4-3 pilot)."""

from __future__ import annotations

from typing import Any

from netsec_v2_contracts import ContractViolation
from .mcp_secrets import mirror_secret, mirror_secret_store, unmirror_secret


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
        # A key the operator saved here must reach the process that needs it.
        # The encrypted store is authoritative; the MCP launcher reads its own
        # plaintext dotenv, so mirror it (no-op for non-MCP secret names).
        mirrored_to_mcp = mirror_secret(name, value)
        _audit_governance(
            "secret.updated",
            {"name": name, "encrypted": True, "mcp_dotenv_mirrored": mirrored_to_mcp},
            actor=str(request.get("actor_id") or "operator"),
        )
        return {"name": name, "encrypted": True, "mcp_dotenv_mirrored": mirrored_to_mcp}
    @app.delete("/secrets/{name}")
    def delete_secret(name: str) -> dict[str, Any]:
        _require_admin()
        deleted = active_secret_store.delete(name)
        removed_from_mcp = unmirror_secret(name)
        _audit_governance(
            "secret.deleted", {"name": name, "mcp_dotenv_updated": removed_from_mcp}
        )
        return {"name": name, "deleted": deleted, "mcp_dotenv_updated": removed_from_mcp}
    @app.post("/secrets:rotate")
    def rotate_secrets() -> dict[str, Any]:
        _require_admin()
        result = active_secret_store.rotate()
        # Rotation re-encrypts the values; the launcher's dotenv must follow.
        mirror_summary = mirror_secret_store(active_secret_store)
        _audit_governance("secret.rotated", {**result, "mcp_dotenv": mirror_summary})
        return {**result, "mcp_dotenv": mirror_summary}
