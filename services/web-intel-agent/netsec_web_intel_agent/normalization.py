from __future__ import annotations

import hashlib
import ipaddress
import re
from typing import Iterable
from urllib.parse import SplitResult, urlsplit, urlunsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator

from netsec_v2_contracts import Asset, AssetStatus, AssetType, SourceReference


class DiscoveredAsset(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    asset_type: AssetType
    value: str = Field(min_length=1)
    source_id: str = Field(min_length=1)
    source_type: str = Field(min_length=1)
    source_uri: str | None = None
    risk_flags: tuple[str, ...] = Field(default_factory=tuple)
    #: Why this discovery says the asset exists.  The intake planner fills it with its reason for
    #: the target, and it rides along into the asset's source reference so the console can say
    #: where a candidate came from.
    source_note: str = ""

    @field_validator("value")
    @classmethod
    def strip_value(cls, value: str) -> str:
        return value.strip()


def normalize_asset_value(asset_type: AssetType, value: str) -> str:
    raw = value.strip()
    if not raw:
        raise ValueError("asset value cannot be empty")
    if asset_type in {AssetType.ROOT_DOMAIN, AssetType.SUBDOMAIN}:
        return _normalize_domain(raw)
    if asset_type is AssetType.URL:
        return _normalize_url(raw)
    if asset_type is AssetType.IP:
        return str(ipaddress.ip_address(raw))
    if asset_type is AssetType.CIDR:
        return str(ipaddress.ip_network(raw, strict=False))
    if asset_type is AssetType.ASN:
        return _normalize_asn(raw)
    if asset_type in {AssetType.SERVICE, AssetType.CERTIFICATE}:
        return raw.lower()
    return raw


def asset_id_for(asset_type: AssetType, normalized_value: str) -> str:
    digest = hashlib.sha256(f"{asset_type.value}:{normalized_value}".encode("utf-8")).hexdigest()[:20]
    return f"asset_{asset_type.value}_{digest}"


def candidate_asset_from_discovery(discovery: DiscoveredAsset) -> Asset:
    normalized = normalize_asset_value(discovery.asset_type, discovery.value)
    return Asset(
        asset_id=asset_id_for(discovery.asset_type, normalized),
        asset_type=discovery.asset_type,
        value=normalized,
        status=AssetStatus.CANDIDATE,
        risk_flags=tuple(sorted(set(discovery.risk_flags))),
        sources=(
            SourceReference(
                source_id=discovery.source_id,
                source_type=discovery.source_type,
                uri=discovery.source_uri,
                note=discovery.source_note,
            ),
        ),
    )


def merge_assets(assets: list[Asset]) -> list[Asset]:
    merged: dict[tuple[AssetType, str], Asset] = {}
    for asset in assets:
        key = (asset.asset_type, normalize_asset_value(asset.asset_type, asset.value))
        current = merged.get(key)
        normalized = asset.model_copy(update={"value": key[1]})
        if current is None:
            merged[key] = normalized
            continue
        merged[key] = current.model_copy(
            update={
                "status": _merged_status(current.status, normalized.status),
                "risk_flags": tuple(sorted({*current.risk_flags, *normalized.risk_flags})),
                "sources": _merge_sources(current.sources, normalized.sources),
                "scope_snapshot_id": current.scope_snapshot_id or normalized.scope_snapshot_id,
                "approved_at": current.approved_at or normalized.approved_at,
            }
        )
    return sorted(merged.values(), key=lambda item: (item.asset_type.value, item.value))


def split_multi_value_discoveries(
    discoveries: Iterable[DiscoveredAsset],
) -> tuple[DiscoveredAsset, ...]:
    """Split LLM/parser rows that packed several values into one field.

    A worker may return ``"apis.example.test; idp-lib.example.test; ..."`` in a
    single discovery value.  URL rows are intentionally left untouched because
    query strings and paths may legitimately contain separators.
    """

    split_types = {
        AssetType.ROOT_DOMAIN,
        AssetType.SUBDOMAIN,
        AssetType.SERVICE,
        AssetType.CIDR,
        AssetType.ASN,
    }
    out: list[DiscoveredAsset] = []
    for discovery in discoveries:
        value = discovery.value or ""
        if discovery.asset_type in split_types and any(separator in value for separator in (";", ",", "，", "、", "\n")):
            parts = tuple(part.strip() for part in re.split(r"[;,，、\n]+", value) if part.strip())
            if len(parts) > 1:
                out.extend(discovery.model_copy(update={"value": part}) for part in parts)
                continue
        out.append(discovery)
    return tuple(out)


def _normalize_domain(value: str) -> str:
    without_scheme = value.split("://", 1)[-1]
    host = without_scheme.split("/", 1)[0].split(":", 1)[0].strip().rstrip(".").lower()
    if not host:
        raise ValueError("domain cannot be empty")
    return host.encode("idna").decode("ascii")


def _normalize_url(value: str) -> str:
    parsed = urlsplit(value if "://" in value else f"https://{value}")
    scheme = (parsed.scheme or "https").lower()
    host = _normalize_domain(parsed.hostname or "")
    port = parsed.port
    netloc = host
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{host}:{port}"
    path = parsed.path or "/"
    normalized = SplitResult(scheme=scheme, netloc=netloc, path=path, query=parsed.query, fragment="")
    return urlunsplit(normalized)


def _normalize_asn(value: str) -> str:
    stripped = value.strip().upper()
    digits = stripped[2:] if stripped.startswith("AS") else stripped
    if not digits.isdigit():
        raise ValueError(f"invalid ASN {value!r}")
    return f"AS{int(digits)}"


def _merged_status(left: AssetStatus, right: AssetStatus) -> AssetStatus:
    order = {
        AssetStatus.APPROVED: 5,
        AssetStatus.OUT_OF_SCOPE: 4,
        AssetStatus.REJECTED: 3,
        AssetStatus.CANDIDATE: 2,
        AssetStatus.RETIRED: 1,
    }
    return left if order[left] >= order[right] else right


def _merge_sources(left: tuple[SourceReference, ...], right: tuple[SourceReference, ...]) -> tuple[SourceReference, ...]:
    by_key: dict[tuple[str, str, str | None], SourceReference] = {}
    for source in (*left, *right):
        key = (source.source_id, source.source_type, source.uri)
        current = by_key.get(key)
        # The same source can arrive twice -- once from the plan's reason and once from a later
        # pass that has no words for it -- so the first non-empty note wins rather than the last
        # arrival, which would blank a reason the operator was already reading.
        if current is not None and current.note and not source.note:
            continue
        by_key[key] = source
    return tuple(sorted(by_key.values(), key=lambda item: (item.source_type, item.source_id, item.uri or "")))
