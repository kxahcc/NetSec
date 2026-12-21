from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from netsec_runtime_v3_contracts import (
    CapabilityPackDefinition,
    CapabilityProviderKind,
)

from agent.kernel.arguments import CapabilityArgumentError
from agent.tools.capability_pack_support import bounded_text, descriptor, workspace_path
from agent.tools.capability_packs import CapabilityPack


SOURCE_REGISTRY_SCHEMA = "netsec.osint_source_registry/1"
SOURCE_REGISTRY_LIMIT = 2 * 1024 * 1024
SOURCE_ENTRY_LIMIT = 2048
SOURCE_MATCH_LIMIT = 64
SOURCE_TYPES = {
    "official",
    "vendor",
    "research",
    "community",
    "aggregator",
    "unverified",
}
_DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$"
)


def _canonical_subject(value: Any) -> str:
    raw = bounded_text(value, 2048).strip()
    if not raw or any(ord(char) < 32 or char.isspace() for char in raw):
        raise CapabilityArgumentError("source subject is invalid")
    if "://" in raw or "/" in raw or "?" in raw or "#" in raw:
        candidate = raw if "://" in raw else "https://" + raw
        try:
            parsed = urlsplit(candidate)
        except ValueError as exc:
            raise CapabilityArgumentError("source subject URL is invalid") from exc
        if parsed.username or parsed.password:
            raise CapabilityArgumentError("source subject URL must not contain credentials")
        host = (parsed.hostname or "").strip().rstrip(".").casefold()
    elif "@" in raw:
        raise CapabilityArgumentError("source subject must be a URL or domain, not an email address")
    else:
        host = raw.split(":", 1)[0].strip().rstrip(".").casefold()
    if not host or not _DOMAIN_PATTERN.fullmatch(host):
        raise CapabilityArgumentError("source subject must resolve to a valid domain name")
    return host


def _normalize_pattern(value: Any) -> tuple[str, bool] | None:
    raw = bounded_text(value, 512).strip().rstrip(".").casefold()
    if not raw:
        return None
    wildcard = raw.startswith("*.")
    domain = raw[2:] if wildcard else raw
    if not _DOMAIN_PATTERN.fullmatch(domain):
        return None
    return domain, wildcard


def _matches(pattern: tuple[str, bool], subject: str) -> str:
    domain, wildcard = pattern
    if not wildcard and subject == domain:
        return "exact"
    if wildcard and subject.endswith("." + domain):
        return "wildcard_suffix"
    return ""


def _load_registry(arguments: Mapping[str, Any], workspace: Path) -> tuple[list[dict[str, Any]], str, bool]:
    requested = str(arguments.get("path") or ".netsec/source-registry.json").strip()
    path = workspace_path(workspace, requested)
    if path is None or not path.is_file():
        return [], requested, False
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise CapabilityArgumentError("source registry could not be read") from exc
    if size > SOURCE_REGISTRY_LIMIT:
        raise CapabilityArgumentError(
            f"source registry exceeds {SOURCE_REGISTRY_LIMIT} bytes"
        )
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CapabilityArgumentError("source registry must be valid UTF-8 JSON") from exc
    if not isinstance(document, Mapping):
        raise CapabilityArgumentError("source registry must decode to an object")
    if document.get("schema_version") != SOURCE_REGISTRY_SCHEMA:
        raise CapabilityArgumentError("unsupported source registry schema_version")
    raw_sources = document.get("sources")
    if not isinstance(raw_sources, list):
        raise CapabilityArgumentError("source registry requires a sources list")
    rows: list[dict[str, Any]] = []
    for raw in raw_sources[:SOURCE_ENTRY_LIMIT]:
        if not isinstance(raw, Mapping):
            continue
        pattern = _normalize_pattern(raw.get("domain") or raw.get("domain_suffix"))
        if pattern is None:
            continue
        source_type = bounded_text(raw.get("source_type") or "unverified", 64).casefold()
        if source_type not in SOURCE_TYPES:
            source_type = "unverified"
        reputation = raw.get("reputation")
        if isinstance(reputation, bool) or not isinstance(reputation, (int, float)):
            reputation = None
        else:
            reputation = min(1.0, max(0.0, float(reputation)))
        categories = [
            bounded_text(item, 80)
            for item in raw.get("categories") or ()
            if bounded_text(item, 80)
        ][:32]
        rows.append(
            {
                "pattern": pattern,
                "organization": bounded_text(
                    raw.get("organization") or raw.get("name"),
                    256,
                ),
                "source_type": source_type,
                "reputation": reputation,
                "vetted": raw.get("vetted") is True,
                "categories": list(dict.fromkeys(categories)),
                "notes": bounded_text(raw.get("notes"), 1000),
            }
        )
    return rows, requested, True


def build_osint_registry_pack(*, workspace: Path) -> CapabilityPack:
    def lookup(
        arguments: Mapping[str, Any],
        task: Any,
        provider: CapabilityProviderKind,
    ) -> Mapping[str, Any]:
        del task, provider
        subject = _canonical_subject(arguments.get("subject"))
        rows, requested_path, loaded = _load_registry(arguments, workspace)
        if not loaded:
            return {
                "kind": "osint_source_registry",
                "status": "unknown",
                "target": subject,
                "summary": "operator source registry is not configured",
                "payload": {
                    "subject": subject,
                    "registry_path": requested_path,
                    "registry_loaded": False,
                    "matches": [],
                    "match_count": 0,
                    "truncated": False,
                    "reason": "source registry file was not found in the task workspace",
                },
            }
        matches: list[dict[str, Any]] = []
        total_matches = 0
        for row in rows:
            match_kind = _matches(row["pattern"], subject)
            if not match_kind:
                continue
            total_matches += 1
            domain, wildcard = row["pattern"]
            if len(matches) >= SOURCE_MATCH_LIMIT:
                continue
            matches.append(
                {
                    "domain": f"*.{domain}" if wildcard else domain,
                    "matched_domain": domain,
                    "match_kind": match_kind,
                    "organization": row["organization"],
                    "source_type": row["source_type"],
                    "reputation": row["reputation"],
                    "reputation_source": "operator_registry",
                    "vetted": row["vetted"],
                    "categories": row["categories"],
                    "notes": row["notes"],
                }
            )
        truncated = total_matches > SOURCE_MATCH_LIMIT
        return {
            "kind": "osint_source_registry",
            "status": "ok" if matches else "unknown",
            "target": subject,
            "summary": (
                f"matched {len(matches)} operator-registered source record(s)"
                if matches
                else "source is not present in the operator registry"
            ),
            "payload": {
                "subject": subject,
                "registry_path": requested_path,
                "registry_loaded": True,
                "matches": matches,
                "match_count": len(matches),
                "truncated": truncated,
            },
        }

    return CapabilityPack(
        CapabilityPackDefinition(
            pack_id="osint-registry",
            domains=("osint", "source", "reputation", "registry"),
            description=(
                "Operator-controlled OSINT source registry matching with provenance, "
                "reputation and exact/subdomain boundary checks."
            ),
            capabilities=(
                descriptor(
                    "osint.source.registry.lookup",
                    ("osint", "source", "reputation", "registry"),
                    "Match a source URL or domain against an operator-provided source registry in the Run workspace. Missing registry files and unmatched sources remain explicitly unknown.",
                    scope_type="none",
                    input_schema={
                        "subject": {"type": "string", "required": True},
                        "path": {"type": "string", "required": False},
                    },
                ),
            ),
        ),
        {},
        capability_handlers={
            "osint.source.registry.lookup": {
                CapabilityProviderKind.PYTHON_RUNTIME: lookup,
            },
        },
    )


__all__ = ["build_osint_registry_pack"]
