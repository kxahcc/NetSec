"""/secrets route group (extracted from app.py create_app, 1A-4-3 pilot)."""

from __future__ import annotations

from typing import Any

from netsec_v2_contracts import ContractViolation
from .mcp_secrets import MCP_SECRET_SPECS, mirror_secret, mirror_secret_store, unmirror_secret
from .secret_store import normalize_owner
from .credential_providers import PROVIDERS, local_tool_rows, provider_rows
from .local_integrations import (
    INTEGRATION_IDS,
    INTEGRATION_SECRET_NAMES,
    apply_local_integration_environment,
    update_override,
)
from .provider_checks import check_reachability, check_usability


def register_secrets_routes(
    app: Any,
    *,
    active_secret_store: Any,
    active_settings: Any,
    _require_admin: Any,
    _audit_governance: Any,
) -> None:
    @app.get("/secrets")
    def list_secrets(owner: str = "") -> dict[str, Any]:
        _require_admin()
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
    def set_secret(name: str, request: dict[str, Any]) -> dict[str, Any]:
        _require_admin()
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
        mirrored_to_mcp = mirror_secret(name, value) if not scope else False
        # Local service integrations (Burp/ZAP/MSF) read their key from the
        # process environment, so saving one here must also push it there --
        # otherwise "configured in the console" would not reach the adapter.
        applied_environment: list[str] = []
        if name in INTEGRATION_SECRET_NAMES.values():
            applied = apply_local_integration_environment(
                runtime_config_path=active_settings.runtime_config_path,
                secret_values={name: value},
            )
            applied_environment = sorted(applied)
        _audit_governance(
            "secret.updated",
            {
                "name": name,
                "encrypted": True,
                "owner": scope,
                "mcp_dotenv_mirrored": mirrored_to_mcp,
                "integration_environment_applied": applied_environment,
            },
            actor=str(request.get("actor_id") or "operator"),
        )
        return {
            "name": name,
            "encrypted": True,
            "owner": scope,
            "mcp_dotenv_mirrored": mirrored_to_mcp,
            "integration_environment_applied": applied_environment,
        }
    @app.delete("/secrets/{name}")
    def delete_secret(name: str, owner: str = "") -> dict[str, Any]:
        _require_admin()
        scope = normalize_owner(owner)
        deleted = active_secret_store.delete(name, owner=scope)
        removed_from_mcp = unmirror_secret(name) if not scope else False
        if name in INTEGRATION_SECRET_NAMES.values():
            # Re-apply with the now-absent value: the adapter must stop using a
            # key that no longer exists in the store.
            apply_local_integration_environment(
                runtime_config_path=active_settings.runtime_config_path,
                secret_values={name: ""},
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
    def rotate_secrets() -> dict[str, Any]:
        _require_admin()
        result = active_secret_store.rotate()
        # Rotation re-encrypts the values; the launcher's dotenv must follow.
        mirror_summary = mirror_secret_store(active_secret_store)
        _audit_governance("secret.rotated", {**result, "mcp_dotenv": mirror_summary})
        return {**result, "mcp_dotenv": mirror_summary}

    @app.get("/credential-providers")
    def list_credential_providers() -> dict[str, Any]:
        """The service list an operator configures: state, keys, where to get them."""

        _require_admin()
        configured = set(active_secret_store.list_names())
        rows = list(provider_rows(configured=tuple(configured)))
        # Local tools (ZAP / Metasploit / Burp) belong in the same list: they are
        # services too, they ship with working local defaults, and their secrets
        # live in the same store.
        rows.extend(local_tool_rows(configured=tuple(configured)))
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
    def check_credential_provider(provider_id: str, kind: str = "reachable") -> dict[str, Any]:
        """Reachability or usability for one provider.

        ``reachable`` asks whether the service answers; ``usable`` asks whether
        the configured key is accepted.  The two are separate because they fail
        for different reasons, and a provider without a built-in probe says so
        instead of reporting a verified key it never verified.
        """

        _require_admin()
        # Local tools (ZAP / Metasploit / Burp) are services too and carry the
        # same two checks; they live in the local registry rather than PROVIDERS.
        local_ids = {f"local:{tool}" for tool in ("zap", "metasploit", "burp")}
        if provider_id not in PROVIDERS and provider_id not in local_ids:
            raise ContractViolation(f"unknown credential provider {provider_id}")
        if kind not in {"reachable", "usable"}:
            raise ContractViolation("kind must be 'reachable' or 'usable'")
        if kind == "reachable":
            result = check_reachability(provider_id)
        else:
            values: dict[str, str] = {}
            provider = PROVIDERS.get(provider_id)
            key_names = (
                tuple(provider.keys)
                if provider is not None
                else ({"local:zap": ("NETSEC_ZAP_API_KEY",), "local:metasploit": ("MSF_RPC_PASS",), "local:burp": ("NETSEC_BURP_API_KEY",)}.get(provider_id, ()))
            )
            for name in key_names:
                try:
                    values[name] = active_secret_store.get_secret(name)
                except Exception:  # noqa: BLE001 - an absent key is a valid state
                    values[name] = ""
            result = check_usability(provider_id, values)
        _audit_governance("credential_provider.checked", result)
        return result

    @app.put("/credential-providers/{provider_id}:settings")
    def update_credential_provider_settings(
        provider_id: str, request: dict[str, Any]
    ) -> dict[str, Any]:
        """Enable/disable a local service integration (ZAP / Metasploit / Burp).

        Burp ships disabled because it needs a local Burp instance, and that
        switch used to live only in the read-only product defaults -- so an
        operator who saved the API key in the console still got "Burp
        integration is disabled".  The choice is now written to
        ``runtime/config/integrations.json`` and pushed into the environment the
        adapters read, so it applies to the next tool call without a restart and
        without editing any file by hand.
        """

        _require_admin()
        if not provider_id.startswith("local:"):
            raise ContractViolation(
                f"{provider_id} is not a local integration; keyed services are enabled by configuring their key"
            )
        integration_id = provider_id.split(":", 1)[1]
        if integration_id not in INTEGRATION_IDS:
            raise ContractViolation(f"unknown local integration {integration_id}")
        if "enabled" not in request:
            raise ContractViolation("enabled is required")
        enabled = bool(request.get("enabled"))
        values: dict[str, Any] = {"enabled": enabled}
        if isinstance(request.get("base_url"), str) and str(request["base_url"]).strip():
            values["base_url"] = str(request["base_url"]).strip()
        update_override(integration_id, values)
        applied = apply_local_integration_environment(
            runtime_config_path=active_settings.runtime_config_path
        )
        _audit_governance(
            "credential_provider.settings_updated",
            {"provider_id": provider_id, "enabled": enabled, "applied": sorted(applied)},
        )
        row = next(
            (
                item
                for item in local_tool_rows(configured=tuple(active_secret_store.list_names()))
                if item.get("provider_id") == provider_id
            ),
            None,
        )
        return {"provider_id": provider_id, "enabled": enabled, "provider": row}


def _public_sources() -> list[dict[str, Any]]:
    return [
        {"provider_id": provider.provider_id, "label": provider.label, "purpose": provider.purpose}
        for provider in PROVIDERS.values()
        if provider.public
    ]
