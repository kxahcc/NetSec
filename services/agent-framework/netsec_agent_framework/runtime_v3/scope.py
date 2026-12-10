from __future__ import annotations

import hashlib
import json
import posixpath
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote, urlsplit

from netsec_runtime_v3_contracts import CapabilityDescriptor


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


def _target(value: str) -> _Target:
    raw = value.strip()
    candidate = raw if "://" in raw else "//" + raw
    parsed = urlsplit(candidate)
    host = (parsed.hostname or "").casefold()
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("invalid target port") from exc
    path = unquote(parsed.path or "/")
    if ".." in path.split("/"):
        path = posixpath.normpath(path)
    if not path.startswith("/"):
        path = "/" + path
    return _Target(
        scheme=parsed.scheme.casefold(),
        host=host,
        port=port,
        path=path,
    )


class ScopeEnvelope:
    """Exact scheme/host/port/path-prefix authorization."""

    def __init__(self, targets: tuple[str, ...] | list[str]) -> None:
        self._targets = tuple(_target(item) for item in targets if item.strip())

    def authorize(self, value: str) -> PolicyDecision:
        if not self._targets:
            return PolicyDecision(False, "empty scope denies all targets")
        try:
            candidate = _target(value)
        except ValueError as exc:
            return PolicyDecision(False, str(exc))
        for allowed in self._targets:
            if allowed.host != candidate.host:
                continue
            if allowed.port != candidate.port:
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
                normalized_target=value.split("#", 1)[0],
            )
        return PolicyDecision(False, "target is outside the authorized scope")


class PolicyEngine:
    def __init__(self, *, scope: ScopeEnvelope, workspace: Path | None = None) -> None:
        self.scope = scope
        self.workspace = workspace.resolve() if workspace else None

    @property
    def scope_hash(self) -> str:
        values = sorted(
            {
                (item.scheme, item.host, item.port, item.path)
                for item in self.scope._targets
            }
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
                return PolicyDecision(False, "path is outside the workspace")
            return PolicyDecision(True, normalized_target=str(path))
        return PolicyDecision(False, "unsupported scope type")
