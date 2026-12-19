"""Operator-editable settings for the local service integrations.

ZAP, Burp and the Metasploit RPC are *local services*: the adapters talk to them
over an API instead of executing a Kali binary.  Their defaults live in the
read-only ``configs/shared/runtime.defaults.yaml`` (``integrations`` block), which is
why Burp ships disabled and why a key typed in the console used to have no
effect at all -- the executor reads ``NETSEC_BURP_*`` from the process
environment, and nothing ever put the operator's credential there.

This module is the single writer/reader of the operator override, and the
bridge from the encrypted vault to the environment the adapters actually read:

* ``runtime/config/integrations.json`` holds ``{"burp": {"enabled": true, ...}}``
  and is merged on top of the committed defaults by every reader
  (``agent.core.config.load_app_config`` for the executors,
  ``credential_providers`` for the console's state, the readiness probes, and
  the tool catalog).
* :func:`apply_local_integration_environment` copies the vault's local-tool
  secrets into the process environment and re-applies the integration
  configuration, so enabling a tool or saving its key takes effect for the next
  tool call instead of the next restart.
"""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

INTEGRATION_IDS = ("metasploit", "zap", "burp")

# Secret-store names each integration reads.  MSF's default password is part of
# the committed defaults (loopback-only bootstrap credential), so its entry is
# the override name rather than a mandatory one.
INTEGRATION_SECRET_NAMES: dict[str, str] = {
    "metasploit": "MSF_RPC_PASS",
    "zap": "NETSEC_ZAP_API_KEY",
    "burp": "NETSEC_BURP_API_KEY",
}

_WRITE_LOCK = threading.Lock()


def override_path() -> Path:
    """``runtime/config/integrations.json`` anchored to the repository root."""

    import os

    configured = str(os.environ.get("NETSEC_INTEGRATIONS_OVERRIDE") or "").strip()
    if configured:
        return Path(configured)
    return Path(__file__).resolve().parents[3] / "runtime" / "config" / "integrations.json"


def load_overrides() -> dict[str, dict[str, Any]]:
    """Return the operator overrides (empty when the file is absent/broken)."""

    path = override_path()
    if not path.exists():
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    integrations = payload.get("integrations") if isinstance(payload, dict) else None
    if not isinstance(integrations, dict):
        return {}
    return {
        str(key): dict(value)
        for key, value in integrations.items()
        if isinstance(value, dict)
    }


def update_override(integration_id: str, values: dict[str, Any]) -> dict[str, Any]:
    """Merge ``values`` into one integration's override and persist it."""

    if integration_id not in INTEGRATION_IDS:
        raise ValueError(f"unknown local integration {integration_id!r}")
    with _WRITE_LOCK:
        overrides = load_overrides()
        current = dict(overrides.get(integration_id) or {})
        for key, value in values.items():
            if value is None:
                current.pop(key, None)
            else:
                current[key] = value
        overrides[integration_id] = current
        path = override_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps({"schema_version": "netsec.integrations/1", "integrations": overrides},
                       ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        return current


def apply_local_integration_environment(
    *,
    runtime_config_path: str,
    secret_values: dict[str, str] | None = None,
) -> dict[str, str]:
    """Push vault secrets and the effective integration config into ``os.environ``.

    Called at startup and after every local-integration change (credential
    saved/removed, enabled toggled) so the adapters see the operator's choice
    without a restart.  Returns the non-secret values that were applied.
    """

    import os

    from agent.core.config import apply_runtime_environment, load_app_config

    applied: dict[str, str] = {}
    for name, value in (secret_values or {}).items():
        if value:
            os.environ[name] = value
            applied[name] = "***"
        else:
            # An explicit empty value means "this credential no longer exists":
            # drop it from the environment so the adapter stops sending it.
            os.environ.pop(name, None)
            applied[name] = ""
    report = apply_runtime_environment(load_app_config(runtime_config_path), overwrite=True)
    applied.update(report)
    return applied


def local_secret_names() -> tuple[str, ...]:
    return tuple(INTEGRATION_SECRET_NAMES.values())
