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
import re
import stat
from pathlib import Path
from typing import Any, Mapping, Sequence

from netsec_runtime_v3_contracts import discover_project_root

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
_MCP_CREDENTIAL_ENV_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,80}$")
_MCP_RESERVED_ENV_NAMES = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TMPDIR",
        "TEMP",
        "TMP",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "APPDATA",
        "LOCALAPPDATA",
        "USERPROFILE",
        "PYTHONPATH",
        "NODE_OPTIONS",
    }
)
_MCP_SAFE_CHILD_ENV_NAMES = (
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "TEMP",
    "TMP",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "APPDATA",
    "LOCALAPPDATA",
    "USERPROFILE",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_DATA_HOME",
)

# What each key is for, whether the connector can work without it, and where an
# operator gets it.  The console renders this so nobody has to guess which of
# ~117 connector tools needs a token.
MCP_SECRET_SPECS: Mapping[str, Mapping[str, str]] = {
    "GITHUB_TOKEN": {
        "label": "GitHub Token",
        "required": "true",
        "purpose": "github-security 的 39 个源码/组织分析工具都依赖它（只读 fine-grained PAT 即可）。",
        "source_url": "https://github.com/settings/tokens",
        "connectors": "github-security, cve",
    },
    "NVD_API_KEY": {
        "label": "NVD API Key",
        "required": "false",
        "purpose": "未配置时 NVD 查询仍可用但限速更严（降级使用）；配置后 cve 的批量版本匹配更快。",
        "source_url": "https://nvd.nist.gov/developers/request-an-api-key",
        "connectors": "cve",
    },
    "SHODAN_API_KEY": {
        "label": "Shodan API Key",
        "required": "true",
        "purpose": "osint 的主机/服务测绘与 shodan_* 工具必需。",
        "source_url": "https://account.shodan.io/",
        "connectors": "osint",
    },
    "VT_API_KEY": {
        "label": "VirusTotal API Key",
        "required": "false",
        "purpose": "osint 的域名/文件信誉查询；未配置时相关工具不可用，其余测绘不受影响。",
        "source_url": "https://www.virustotal.com/gui/my-apikey",
        "connectors": "osint",
    },
    "ST_API_KEY": {
        "label": "SecurityTrails API Key",
        "required": "false",
        "purpose": "osint 的历史 DNS/子域情报；未配置时降级为其它来源。",
        "source_url": "https://securitytrails.com/app/account/credentials",
        "connectors": "osint",
    },
    "CENSYS_API_ID": {
        "label": "Censys API ID",
        "required": "false",
        "purpose": "osint 的证书/暴露面检索（与 Secret 成对配置）。",
        "source_url": "https://search.censys.io/account/api",
        "connectors": "osint",
    },
    "CENSYS_API_SECRET": {
        "label": "Censys API Secret",
        "required": "false",
        "purpose": "osint 的证书/暴露面检索（与 API ID 成对配置）。",
        "source_url": "https://search.censys.io/account/api",
        "connectors": "osint",
    },
}


def normalize_mcp_credential_env(value: object) -> tuple[str, ...]:
    """Validate the explicit environment-variable allowlist for one MCP server."""

    if value in (None, ""):
        return ()
    if isinstance(value, str):
        items = (value,)
    elif isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        items = tuple(value)
    else:
        raise ValueError("credential_env must be a list of environment variable names")
    normalized: list[str] = []
    for raw in items:
        name = str(raw or "").strip().upper()
        if not name:
            continue
        if not _MCP_CREDENTIAL_ENV_RE.fullmatch(name):
            raise ValueError(f"credential_env name is invalid: {raw!r}")
        if name in _MCP_RESERVED_ENV_NAMES or name.startswith("NETSEC_"):
            raise ValueError(f"credential_env name is reserved: {name}")
        if name not in normalized:
            normalized.append(name)
    if len(normalized) > 32:
        raise ValueError("credential_env may declare at most 32 environment variables")
    return tuple(normalized)

# Tool-level inference: a tool whose name/description names a provider consumes
# that provider's credential.  Declared per-tool overrides in the connector
# config win over this table; a tool that matches nothing inherits its
# connector's required keys as *optional* (the connector can still serve it).
# Anchored on purpose: a bare "st_" also matches "host_", and a false
# "needs SecurityTrails" verdict is worse than no verdict.
MCP_TOOL_CREDENTIAL_KEYWORDS: tuple[tuple["re.Pattern[str]", str], ...] = tuple(
    (re.compile(pattern), secret)
    for pattern, secret in (
        (r"\bshodan\b", "SHODAN_API_KEY"),
        (r"\bvirus\s*total\b|\bvt_", "VT_API_KEY"),
        (r"\bsecurity\s*trails\b", "ST_API_KEY"),
        (r"\bcensys\b", "CENSYS_API_ID"),
        (
            r"\bgithub\b|\bgh_|code_scan|dependency|gitleaks|secret_scan|repo(?:sitory)?_scan",
            "GITHUB_TOKEN",
        ),
        (r"\bnvd\b|\bcpe\b|cve_by_product|cpe_match|cpe_search", "NVD_API_KEY"),
    )
)


def secret_spec(name: str) -> Mapping[str, str]:
    return MCP_SECRET_SPECS.get(str(name or "").strip(), {})


def secret_is_required(name: str) -> bool:
    return str(secret_spec(name).get("required", "true")).lower() == "true"


def tool_credential_requirement(
    server_id: str, tool_name: str, description: str = ""
) -> dict[str, object]:
    """Which credentials one connector tool needs, and whether it degrades without them.

    ``required`` means the tool cannot work at all; ``optional`` means it still
    runs but at reduced coverage/rate (for example NVD without an API key).
    """

    text = f"{tool_name} {description}".lower()
    matched: list[str] = []
    for pattern, secret in MCP_TOOL_CREDENTIAL_KEYWORDS:
        if secret not in matched and pattern.search(text):
            matched.append(secret)
    if not matched:
        # No provider signal.  Do not guess: claiming a tool needs (or does not
        # need) a credential it never mentions is how a catalog starts lying.
        return {"required": [], "optional": [], "source": "unknown"}
    required = [name for name in matched if secret_is_required(name)]
    optional = [name for name in matched if not secret_is_required(name)]
    return {"required": required, "optional": optional, "source": "tool_keyword"}


def tool_credential_status(
    server_id: str,
    tool_name: str,
    description: str = "",
    *,
    configured: tuple[str, ...] | None = None,
    path: str | os.PathLike[str] | None = None,
) -> dict[str, object]:
    """Return the credential verdict for one connector tool.

    ``mode`` is one of ``ready`` / ``degraded`` / ``blocked``: the console and
    the agent catalog use it so a listed tool never silently pretends to be
    fully usable when it is not.
    """

    requirement = tool_credential_requirement(server_id, tool_name, description)
    present = set(configured if configured is not None else configured_secret_names(path=path))
    missing_required = [name for name in requirement["required"] if name not in present]
    missing_optional = [name for name in requirement["optional"] if name not in present]
    if missing_required:
        mode = "blocked"
    elif missing_optional:
        mode = "degraded"
    else:
        mode = "ready"
    return {
        "mode": mode,
        "missing_required": missing_required,
        "missing_optional": missing_optional,
        "source": requirement["source"],
    }


def connector_credential_rows(
    server_id: str,
    *,
    extra_names: Sequence[str] = (),
    required_names: Sequence[str] | None = None,
    path: str | os.PathLike[str] | None = None,
) -> tuple[dict[str, object], ...]:
    """Per-key rows for the console: name, purpose, where to get it, configured?"""

    configured = set(configured_secret_names(path=path))
    rows: list[dict[str, object]] = []
    required_lookup = (
        {str(name).strip().upper() for name in required_names}
        if required_names is not None
        else None
    )
    for name in secret_names_for(server_id, extra_names):
        spec = secret_spec(name)
        required = secret_is_required(name) if spec else (
            name in required_lookup
            if required_lookup is not None
            else True
        )
        rows.append(
            {
                "name": name,
                "label": str(spec.get("label") or name),
                "required": required,
                "configured": name in configured,
                "purpose": str(spec.get("purpose") or ""),
                "source_url": str(spec.get("source_url") or ""),
            }
        )
    return tuple(rows)


def mcp_secret_path(path: str | os.PathLike[str] | None = None) -> Path:
    """Resolve the launcher's dotenv path from a stable anchor, never from cwd.

    The launcher derives its directory from the script's own location, so a
    ``Path.cwd()``-based default only matched when the control plane happened to
    be started from the repository root.  Any other start (a manual
    ``python -m netsec_control_plane`` from ``$HOME``, a future systemd unit
    without ``WorkingDirectory``, a different ``NETSEC_PROJECT_DIR``) would
    mirror the key to a second file while the launcher kept reading the first -
    the console says "configured" and the connector still has no token.  The
    anchor is therefore the package location (same repository root the launcher
    computes), with the documented overrides taking precedence.
    """

    if path is not None:
        return Path(path)
    override = os.environ.get(MCP_SECRET_ENV_OVERRIDE, "").strip()
    if override:
        return Path(override)
    project_dir = os.environ.get("NETSEC_PROJECT_DIR", "").strip()
    if project_dir:
        return Path(project_dir) / "runtime" / "secrets" / MCP_SECRET_FILE_NAME
    # services/control_plane/netsec_control_plane/mcp_secrets.py -> repository root
    repo_root = discover_project_root(Path(__file__))
    candidate = repo_root / "runtime" / "secrets" / MCP_SECRET_FILE_NAME
    if repo_root.exists():
        return candidate
    return Path.cwd().resolve() / "runtime" / "secrets" / MCP_SECRET_FILE_NAME


def is_mcp_secret_name(
    name: str,
    *,
    allowed_names: Sequence[str] = (),
) -> bool:
    candidate = str(name or "").strip()
    return candidate in {
        secret for names in MCP_CONNECTOR_SECRETS.values() for secret in names
    } or candidate in normalize_mcp_credential_env(tuple(allowed_names))


def secret_names_for(
    connector_id: str,
    extra_names: Sequence[str] = (),
) -> tuple[str, ...]:
    base = MCP_CONNECTOR_SECRETS.get(str(connector_id or "").strip(), ())
    return tuple(dict.fromkeys((*base, *normalize_mcp_credential_env(tuple(extra_names)))))


def mcp_catalog_secret_names(
    *,
    connectors: Sequence[Any] = (),
    tool_schemas: Sequence[Any] = (),
) -> tuple[str, ...]:
    names: set[str] = set()
    for connector in connectors:
        names.update(
            normalize_mcp_credential_env(
                tuple(getattr(connector, "credential_env", ()) or ())
            )
        )
    for schema in tool_schemas:
        for field in ("required_credentials", "optional_credentials"):
            for name in getattr(schema, field, ()) or ():
                try:
                    names.update(normalize_mcp_credential_env((name,)))
                except ValueError:
                    continue
    return tuple(sorted(names))


def mcp_response_secret_names(response: Any) -> tuple[str, ...]:
    return mcp_catalog_secret_names(
        connectors=tuple(getattr(response, "connectors", ()) or ()),
        tool_schemas=tuple(getattr(response, "tool_schemas", ()) or ()),
    )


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


def mirror_secret(
    name: str,
    value: str,
    *,
    path: str | os.PathLike[str] | None = None,
    allowed_names: Sequence[str] = (),
) -> bool:
    """Copy one MCP credential into the launcher's dotenv.  Returns whether it applied."""

    secret = str(name or "").strip()
    if not is_mcp_secret_name(secret, allowed_names=allowed_names) or not str(value or ""):
        return False
    target = mcp_secret_path(path)
    secrets = parse_dotenv(target.read_text(encoding="utf-8")) if target.exists() else {}
    secrets[secret] = str(value)
    _write_dotenv(secrets, target)
    return True


def unmirror_secret(
    name: str,
    *,
    path: str | os.PathLike[str] | None = None,
    allowed_names: Sequence[str] = (),
) -> bool:
    secret = str(name or "").strip()
    if not is_mcp_secret_name(secret, allowed_names=allowed_names):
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
    secret_store: Any,
    *,
    path: str | os.PathLike[str] | None = None,
    allowed_names: Sequence[str] = (),
) -> dict[str, Any]:
    """Sync every MCP credential the encrypted store holds into the dotenv.

    This is idempotent and safe to call on startup, so a key that was saved
    before this mirror existed starts working without being re-entered.
    """

    mirrored: list[str] = []
    missing: list[str] = []
    failures: list[str] = []
    configured_names: list[tuple[str, str]] = []
    for connector, names in MCP_CONNECTOR_SECRETS.items():
        configured_names.extend((connector, name) for name in names)
    configured_names.extend(
        ("custom", name)
        for name in normalize_mcp_credential_env(tuple(allowed_names))
        if name not in {inner for _connector, inner in configured_names}
    )
    for connector, name in configured_names:
        try:
            value = secret_store.get_secret(name)
        except Exception:  # noqa: BLE001 - a missing key is not an error here
            value = ""
        if not str(value or "").strip():
            missing.append(f"{connector}:{name}")
            continue
        try:
            if mirror_secret(
                name,
                value,
                path=path,
                allowed_names=tuple(allowed_names),
            ):
                mirrored.append(name)
        except Exception as exc:  # noqa: BLE001 - best-effort mirror
            failures.append(f"{name}:{type(exc).__name__}")
    return {"mirrored": sorted(set(mirrored)), "missing": missing, "failures": failures}


def _safe_child_environment() -> dict[str, str]:
    return {
        name: os.environ[name]
        for name in _MCP_SAFE_CHILD_ENV_NAMES
        if name in os.environ
    }


def mcp_process_environment(
    connector_id: str,
    *,
    extra_names: Sequence[str] = (),
    path: str | os.PathLike[str] | None = None,
) -> dict[str, str]:
    """Build the minimal MCP child environment with only declared credentials."""

    target = mcp_secret_path(path)
    allowed = secret_names_for(connector_id, extra_names)
    environment = _safe_child_environment()
    environment[MCP_SECRET_ENV_OVERRIDE] = str(target)
    environment["NETSEC_MCP_ALLOWED_SECRETS"] = " ".join(allowed)
    if target.exists():
        values = parse_dotenv(target.read_text(encoding="utf-8"))
        for name in allowed:
            value = str(values.get(name) or "")
            if value:
                environment[name] = value
    return environment
