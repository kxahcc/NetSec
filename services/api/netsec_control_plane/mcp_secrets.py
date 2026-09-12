"""Key chain for external MCP connectors.

The stdio launcher (``deploy/scripts/kali/run-mcp-connector.sh``) exports the
credentials a connector may use from ``runtime/secrets/mcp-connectors.env``
(overridable with ``NETSEC_MCP_SECRET_FILE``).  Nothing in the Python services
ever wrote that file, so a key saved in Web Settings went into the encrypted
store and no process ever saw it: the connector kept starting without its
token no matter what the console showed.

This module closes the chain the same way the model provider already does it -
the encrypted store stays authoritative, and the plaintext dotenv that the
launcher reads is kept in sync - and it owns the connector -> secret-name
mapping so the console can tell an operator which keys a connector needs.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Any, Mapping

# Keep in sync with ``ALLOWED_SECRET_NAMES`` in
# deploy/scripts/kali/run-mcp-connector.sh; ``test_mcp_secret_chain.py`` fails
# if the two lists drift, because a mismatch silently drops a credential.
MCP_CONNECTOR_SECRETS: Mapping[str, tuple[str, ...]] = {
    "github-security": ("GITHUB_TOKEN",),
    "cve": ("NVD_API_KEY", "GITHUB_TOKEN"),
    "osint": (
        "SHODAN_API_KEY",
        "VT_API_KEY",
        "ST_API_KEY",
        "CENSYS_API_ID",
        "CENSYS_API_SECRET",
    ),
}

MCP_SECRET_FILE_NAME = "mcp-connectors.env"
MCP_SECRET_ENV_OVERRIDE = "NETSEC_MCP_SECRET_FILE"


def mcp_secret_path(path: str | os.PathLike[str] | None = None) -> Path:
    """Resolve the launcher's dotenv path (override, repo default, or explicit)."""

    if path is not None:
        return Path(path)
    override = os.environ.get(MCP_SECRET_ENV_OVERRIDE, "").strip()
    if override:
        return Path(override)
    return Path.cwd().resolve() / "runtime" / "secrets" / MCP_SECRET_FILE_NAME


def is_mcp_secret_name(name: str) -> bool:
    return str(name or "").strip() in {
        secret for names in MCP_CONNECTOR_SECRETS.values() for secret in names
    }


def secret_names_for(connector_id: str) -> tuple[str, ...]:
    return tuple(MCP_CONNECTOR_SECRETS.get(str(connector_id or "").strip(), ()))


def connectors_needing(name: str) -> tuple[str, ...]:
    secret = str(name or "").strip()
    return tuple(
        connector for connector, names in MCP_CONNECTOR_SECRETS.items() if secret in names
    )


def parse_dotenv(content: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in str(content or "").splitlines():
        text = line.strip()
        if not text or text.startswith("#") or "=" not in text:
            continue
        key, _, value = text.partition("=")
        key = key.strip()
        value = value.strip()
        if value[:1] == value[-1:] and value[:1] in {'"', "'"} and len(value) >= 2:
            value = value[1:-1]
        if key:
            parsed[key] = value
    return parsed


def _write_dotenv(secrets: Mapping[str, str], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    content = "".join(f"{key}={value}\n" for key, value in sorted(secrets.items()))
    temp.write_text(content, encoding="utf-8")
    temp.replace(path)
    try:
        path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    except OSError:  # pragma: no cover - platform dependent
        pass


def mirror_secret(name: str, value: str, *, path: str | os.PathLike[str] | None = None) -> bool:
    """Copy one MCP credential into the launcher's dotenv.  Returns whether it applied."""

    secret = str(name or "").strip()
    if not is_mcp_secret_name(secret) or not str(value or ""):
        return False
    target = mcp_secret_path(path)
    secrets = parse_dotenv(target.read_text(encoding="utf-8")) if target.exists() else {}
    secrets[secret] = str(value)
    _write_dotenv(secrets, target)
    return True


def unmirror_secret(name: str, *, path: str | os.PathLike[str] | None = None) -> bool:
    secret = str(name or "").strip()
    if not is_mcp_secret_name(secret):
        return False
    target = mcp_secret_path(path)
    if not target.exists():
        return False
    secrets = parse_dotenv(target.read_text(encoding="utf-8"))
    if secret not in secrets:
        return False
    secrets.pop(secret, None)
    if secrets:
        _write_dotenv(secrets, target)
    else:
        target.unlink(missing_ok=True)
    return True


def configured_secret_names(*, path: str | os.PathLike[str] | None = None) -> tuple[str, ...]:
    """Names present with a non-empty value in the launcher's dotenv."""

    target = mcp_secret_path(path)
    if not target.exists():
        return ()
    secrets = parse_dotenv(target.read_text(encoding="utf-8"))
    return tuple(sorted(name for name, value in secrets.items() if str(value or "").strip()))


def mirror_secret_store(
    secret_store: Any, *, path: str | os.PathLike[str] | None = None
) -> dict[str, Any]:
    """Sync every MCP credential the encrypted store holds into the dotenv.

    This is idempotent and safe to call on startup, so a key that was saved
    before this mirror existed starts working without being re-entered.
    """

    mirrored: list[str] = []
    missing: list[str] = []
    failures: list[str] = []
    for connector, names in MCP_CONNECTOR_SECRETS.items():
        for name in names:
            try:
                value = secret_store.get_secret(name)
            except Exception:  # noqa: BLE001 - a missing key is not an error here
                value = ""
            if not str(value or "").strip():
                missing.append(f"{connector}:{name}")
                continue
            try:
                if mirror_secret(name, value, path=path):
                    mirrored.append(name)
            except Exception as exc:  # noqa: BLE001 - best-effort mirror
                failures.append(f"{name}:{type(exc).__name__}")
    return {"mirrored": sorted(set(mirrored)), "missing": missing, "failures": failures}
