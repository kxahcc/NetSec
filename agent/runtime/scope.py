from __future__ import annotations

import hashlib
import ipaddress
import json
import posixpath
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote, unquote_plus, urlsplit

from netsec_runtime_v3_contracts import CapabilityDescriptor

from agent.runtime.workspace_safety import WORKSPACE_PATH_ERROR


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    reason: str = ""
    normalized_target: str = ""


@dataclass(frozen=True)
class _Target:
    scheme: str
    host: str
    port: int | None
    path: str
    network: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None
    wildcard_suffix: str = ""
    host_only: bool = False
    query: str = ""


_SENSITIVE_QUERY_KEYS = frozenset(
    {
        "auth",
        "authorization",
        "cookie",
        "credential",
        "credentials",
        "key",
        "password",
        "passwd",
        "secret",
        "signature",
        "sig",
        "token",
    }
)
_CREDENTIAL_QUERY_VALUE = re.compile(r"(?i)^(?:bearer|basic)\s+\S+$")


def _sensitive_query_key(value: str) -> bool:
    normalized = re.sub(r"[^a-z0-9]+", "_", value.casefold()).strip("_")
    return normalized in _SENSITIVE_QUERY_KEYS or normalized.endswith(
        (
            "_api_key",
            "_access_key",
            "_auth",
            "_cookie",
            "_credential",
            "_credentials",
            "_key",
            "_password",
            "_passwd",
            "_secret",
            "_sig",
            "_signature",
            "_token",
        )
    )


def _redact_query(query: str) -> str:
    if not query:
        return ""
    redacted: list[str] = []
    for part in query.split("&"):
        raw_key, _, raw_value = part.partition("=")
        decoded_key = unquote_plus(raw_key)
        decoded_value = unquote_plus(raw_value)
        if _sensitive_query_key(decoded_key) or _CREDENTIAL_QUERY_VALUE.fullmatch(
            decoded_value.strip()
        ):
            redacted.append(f"{raw_key}=[REDACTED]")
        else:
            redacted.append(part)
    return "&".join(redacted)


def _target(value: str) -> _Target:
    raw = value.strip()
    host_only = bool(
        raw
        and "://" not in raw
        and "/" not in raw
        and ":" not in raw
        and not raw.startswith("*.")
    )
    if "://" not in raw:
        try:
            network = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            network = None
        if network is not None:
            return _Target(
                scheme="",
                host=str(network.network_address),
                port=None,
                path="/",
                network=network,
            )
    candidate = raw if "://" in raw else "//" + raw
    parsed = urlsplit(candidate)
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("target must not embed credentials")
    host = (parsed.hostname or "").casefold()
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("invalid target port") from exc
    if port is None and parsed.scheme:
        scheme = parsed.scheme.casefold()
        port = 443 if scheme == "https" else 80 if scheme == "http" else None
    path = unquote(parsed.path or "/").replace("\\", "/")
    if ".." in path.split("/"):
        path = posixpath.normpath(path)
    if not path.startswith("/"):
        path = "/" + path
    return _Target(
        scheme=parsed.scheme.casefold(),
        host=host,
        port=port,
        path=path,
        wildcard_suffix=(host[2:] if host.startswith("*.") else ""),
        host_only=host_only,
        query=_redact_query(parsed.query),
    )


def _canonical_target(target: _Target, *, raw: str) -> str:
    if target.network is not None:
        if target.network.prefixlen == target.network.max_prefixlen:
            return str(target.network.network_address)
        return str(target.network)
    host = f"[{target.host}]" if ":" in target.host else target.host
    default_port = (
        443
        if target.scheme == "https"
        else 80
        if target.scheme == "http"
        else None
    )
    authority = host
    if target.port is not None and target.port != default_port:
        authority = f"{host}:{target.port}"
    prefix = f"{target.scheme}://{authority}" if target.scheme else authority
    path = "" if target.path == "/" else target.path
    return prefix + path + (f"?{target.query}" if target.query else "")


class ScopeEnvelope:
    """Exact scheme/host/port/path-prefix authorization."""

    def __init__(self, targets: tuple[str, ...] | list[str]) -> None:
        self._targets = tuple(_target(item) for item in targets if item.strip())

    def export_targets(self) -> tuple[str, ...]:
        """Return canonical scope targets safe for typed cross-process transport."""

        return tuple(
            _canonical_target(item, raw="")
            for item in self._targets
        )

    def authorize(self, value: str) -> PolicyDecision:
        if not self._targets:
            return PolicyDecision(False, "empty scope denies all targets")
        try:
            candidate = _target(value)
        except ValueError as exc:
            return PolicyDecision(False, str(exc))
        for allowed in self._targets:
            if allowed.host_only:
                if allowed.host != candidate.host:
                    continue
                return PolicyDecision(
                    True,
                    normalized_target=_canonical_target(candidate, raw=value),
                )
            if allowed.network is not None:
                if candidate.network is not None:
                    if candidate.network.version != allowed.network.version:
                        continue
                    if not candidate.network.subnet_of(allowed.network):
                        continue
                else:
                    try:
                        address = ipaddress.ip_address(candidate.host)
                    except ValueError:
                        continue
                    if (
                        address.version != allowed.network.version
                        or address not in allowed.network
                    ):
                        continue
            elif allowed.wildcard_suffix:
                if (
                    candidate.host == allowed.wildcard_suffix
                    or not candidate.host.endswith("." + allowed.wildcard_suffix)
                ):
                    continue
            elif allowed.host != candidate.host:
                continue
            if allowed.port != candidate.port and not (
                allowed.port is None
                and (allowed.network is not None or bool(allowed.wildcard_suffix))
            ):
                continue
            if allowed.scheme and allowed.scheme != candidate.scheme:
                continue
            base_path = allowed.path.rstrip("/") or "/"
            if (
                base_path != "/"
                and candidate.path != base_path
                and not candidate.path.startswith(base_path + "/")
            ):
                continue
            return PolicyDecision(
                True,
                normalized_target=_canonical_target(
                    candidate,
                    raw=value,
                ),
            )
        return PolicyDecision(False, "target is outside the authorized scope")


class ResourceScopeEnvelope:
    """Exact or hierarchical authorization for non-network resources."""

    def __init__(self, targets: tuple[str, ...] | list[str]) -> None:
        self._targets = tuple(
            dict.fromkeys(
                item.strip().strip("/")
                for item in targets
                if item and item.strip().strip("/")
            )
        )

    def authorize(self, value: str) -> PolicyDecision:
        if not self._targets:
            return PolicyDecision(False, "empty resource scope denies all targets")
        candidate = value.strip().strip("/")
        if not candidate:
            return PolicyDecision(False, "resource target is required")
        for allowed in self._targets:
            if candidate == allowed or candidate.startswith(allowed + "/"):
                return PolicyDecision(True, normalized_target=candidate)
        return PolicyDecision(False, "resource is outside the authorized scope")


class PolicyEngine:
    def __init__(
        self,
        *,
        scope: ScopeEnvelope,
        resource_scopes: tuple[str, ...] | list[str] = (),
        workspace: Path | None = None,
    ) -> None:
        self.scope = scope
        self.resource_scopes = ResourceScopeEnvelope(tuple(resource_scopes))
        self.workspace = workspace.resolve() if workspace else None

    @property
    def scope_hash(self) -> str:
        def sortable_part(value: object) -> tuple[int, int, str]:
            if value is None:
                return (0, 0, "")
            if isinstance(value, int):
                return (1, value, "")
            return (2, 0, str(value))

        values = sorted(
            {
                (item.scheme, item.host, item.port, item.path)
                + (str(item.network) if item.network is not None else "",)
                + (item.wildcard_suffix,)
                for item in self.scope._targets
            },
            key=lambda row: tuple(sortable_part(part) for part in row),
        )
        values.extend(
            ("resource", target, 0, "/")
            for target in self.resource_scopes._targets
        )
        return hashlib.sha256(
            json.dumps(values, separators=(",", ":"), default=str).encode("utf-8")
        ).hexdigest()

    def evaluate(
        self,
        capability: CapabilityDescriptor,
        target: str,
    ) -> PolicyDecision:
        if not capability.requires_scope or capability.scope_type == "none":
            return PolicyDecision(True, normalized_target=target)
        if capability.scope_type == "network":
            return self.scope.authorize(target)
        if capability.scope_type == "workspace":
            if self.workspace is None:
                return PolicyDecision(False, "workspace scope is not configured")
            try:
                path = Path(target).resolve()
                path.relative_to(self.workspace)
            except (OSError, ValueError):
                return PolicyDecision(False, WORKSPACE_PATH_ERROR)
            return PolicyDecision(True, normalized_target=str(path))
        if capability.scope_type == "resource":
            return self.resource_scopes.authorize(target)
        return PolicyDecision(False, "unsupported scope type")
