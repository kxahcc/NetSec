"""/secrets route group (extracted from app.py create_app, 1A-4-3 pilot)."""

from __future__ import annotations

from typing import Any

from fastapi import Request

from .control_plane_errors import ControlPlaneContractError as ContractViolation
from .mcp_secrets import (
    MCP_SECRET_SPECS,
    mirror_secret,
    mirror_secret_store,
    mcp_response_secret_names,
    unmirror_secret,
)
from .secret_store import normalize_owner
from .credential_providers import PROVIDERS, provider_rows
from .provider_checks import check_reachability, check_usability


def register_secrets_routes(
    app: Any,
    *,
    active_secret_store: Any,
    active_settings: Any,
    _require_admin: Any,
    _audit_governance: Any,
    active_mcp_connector_store: Any = None,
) -> None:
    def mcp_allowed_secret_names() -> tuple[str, ...]:
        if active_mcp_connector_store is None:
            return ()
        try:
            return mcp_response_secret_names(active_mcp_connector_store.response())
        except Exception:
            return ()

    @app.get("/secrets")
    def list_secrets(request: Request, owner: str = "") -> dict[str, Any]:
        _require_admin(request)
        scope = normalize_owner(owner)
        return {
            "secrets": list(active_secret_store.list_names(owner=scope)),
            "owner": scope,
            "owners": list(active_secret_store.list_owners()),
            # The known credential names with their plain-language purpose, so
            # the console can offer a list with explanations instead of asking
            # an operator to type an exact environment-variable name from
            # memory.  One registry, read by the MCP panel and this one.
            "specs": [
                {
                    "name": name,
                    "label": str(spec.get("label") or name),
                    "required": str(spec.get("required", "true")).lower() == "true",
                    "purpose": str(spec.get("purpose") or ""),
                    "source_url": str(spec.get("source_url") or ""),
                    "connectors": str(spec.get("connectors") or ""),
                }
                for name, spec in MCP_SECRET_SPECS.items()
            ],
        }
    @app.put("/secrets/{name}")
    def set_secret(name: str, http_request: Request, request: dict[str, Any]) -> dict[str, Any]:
        _require_admin(http_request)
        value = str(request.get("value") or "")
        if not value:
            raise ContractViolation("secret value is required")
        # Owner scope: empty means the global/default scope, which is what an
        # installation without authentication always resolves to.  A named scope
        # is the same code path, so enabling authentication later changes no
        # structure and needs no migration.
        scope = normalize_owner(request.get("owner"))
        active_secret_store.set_secret(name, value, owner=scope)
        # A key the operator saved here must reach the process that needs it.
        # The encrypted store is authoritative; the MCP launcher reads its own
        # plaintext dotenv, so mirror it (no-op for non-MCP secret names).
        mirrored_to_mcp = (
            mirror_secret(
                name,
                value,
                allowed_names=mcp_allowed_secret_names(),
            )
            if not scope
            else False
        )
        _audit_governance(
            "secret.updated",
            {
                "name": name,
                "encrypted": True,
                "owner": scope,
                "mcp_dotenv_mirrored": mirrored_to_mcp,
            },
            actor=str(request.get("actor_id") or "operator"),
        )
        return {
            "name": name,
            "encrypted": True,
            "owner": scope,
            "mcp_dotenv_mirrored": mirrored_to_mcp,
        }
    @app.delete("/secrets/{name}")
    def delete_secret(http_request: Request, name: str, owner: str = "") -> dict[str, Any]:
        _require_admin(http_request)
        scope = normalize_owner(owner)
        deleted = active_secret_store.delete(name, owner=scope)
        removed_from_mcp = (
            unmirror_secret(
                name,
                allowed_names=mcp_allowed_secret_names(),
            )
            if not scope
            else False
        )
        _audit_governance(
            "secret.deleted", {"name": name, "owner": scope, "mcp_dotenv_updated": removed_from_mcp}
        )
        return {
            "name": name,
            "deleted": deleted,
            "owner": scope,
            "mcp_dotenv_updated": removed_from_mcp,
        }
    @app.post("/secrets:rotate")
    def rotate_secrets(request: Request) -> dict[str, Any]:
        _require_admin(request)
        result = active_secret_store.rotate()
        # Rotation re-encrypts the values; the launcher's dotenv must follow.
        mirror_summary = mirror_secret_store(
            active_secret_store,
            allowed_names=mcp_allowed_secret_names(),
        )
        _audit_governance("secret.rotated", {**result, "mcp_dotenv": mirror_summary})
        return {**result, "mcp_dotenv": mirror_summary}

    @app.get("/credential-providers")
    def list_credential_providers(request: Request) -> dict[str, Any]:
        """The service list an operator configures: state, keys, where to get them."""

        _require_admin(request)
        configured = set(active_secret_store.list_names())
        rows = list(provider_rows(configured=tuple(configured)))
        for row in rows:
            row["keys"] = [
                {
                    "name": item.get("name") if isinstance(item, dict) else item,
                    "configured": (item.get("configured") if isinstance(item, dict) else item in configured),
                    "required": (
                        item.get("required")
                        if isinstance(item, dict)
                        else item in (row.get("required_keys") or ())
                    ),
                }
                for item in (row.get("keys") or ())
            ]
        return {"providers": rows, "public_sources": _public_sources()}

    @app.post("/credential-providers/{provider_id}:check")
    def check_credential_provider(
        provider_id: str,
        request: Request,
        kind: str = "reachable",
    ) -> dict[str, Any]:
        """Reachability or usability for one provider.

        ``reachable`` asks whether the service answers; ``usable`` asks whether
        the configured key is accepted.  The two are separate because they fail
        for different reasons, and a provider without a built-in probe says so
        instead of reporting a verified key it never verified.
        """

        _require_admin(request)
        if provider_id not in PROVIDERS:
            raise ContractViolation(f"unknown credential provider {provider_id}")
        if kind not in {"reachable", "usable"}:
            raise ContractViolation("kind must be 'reachable' or 'usable'")
        if kind == "reachable":
            result = check_reachability(provider_id)
        else:
            values: dict[str, str] = {}
            provider = PROVIDERS.get(provider_id)
            key_names = tuple(provider.keys) if provider is not None else ()
            for name in key_names:
                try:
                    values[name] = active_secret_store.get_secret(name)
                except Exception:  # noqa: BLE001 - an absent key is a valid state
                    values[name] = ""
            result = check_usability(provider_id, values)
        _audit_governance("credential_provider.checked", result)
        return result

def _public_sources() -> list[dict[str, Any]]:
    return [
        {"provider_id": provider.provider_id, "label": provider.label, "purpose": provider.purpose}
        for provider in PROVIDERS.values()
        if provider.public
    ]
