from __future__ import annotations

import hashlib
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from netsec_v2_contracts import (
    BenchmarkObjectiveAdapter,
    LayeredQuotas,
    RiskMode,
    ScopePolicySnapshot,
)
from netsec_web_intel_agent import normalize_asset_value
from netsec_v2_contracts import AssetType
from .localization import ResponseLanguage


class EngagementCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    engagement_id: str = Field(default_factory=lambda: f"eng_{uuid4().hex}", min_length=1)
    title: str = Field(default="", max_length=200)
    root_domains: tuple[str, ...] = Field(default_factory=tuple)
    root_urls: tuple[str, ...] = Field(default_factory=tuple)
    cidrs: tuple[str, ...] = Field(default_factory=tuple)
    asns: tuple[str, ...] = Field(default_factory=tuple)
    denied_patterns: tuple[str, ...] = Field(default_factory=tuple)
    risk_mode: RiskMode = RiskMode.OPEN_MODE
    quotas: LayeredQuotas = Field(default_factory=LayeredQuotas)
    proof_channels: tuple[str, ...] = Field(default_factory=tuple)
    benchmark_mode: bool = False
    benchmark_adapter: BenchmarkObjectiveAdapter | None = None
    allowed_methods: tuple[str, ...] = Field(default_factory=lambda: ("GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"))
    destructive_max_score: int = Field(default=4, ge=0, le=4)
    allow_authenticated: bool = True
    allow_canary: bool = True
    allow_oob: bool = True
    time_window_start: datetime | None = None
    time_window_end: datetime | None = None
    roe_notes: str = Field(default="", max_length=4000)
    objectives: str = Field(default="", max_length=4000)
    lab_profile_ref: str = Field(default="", max_length=500)
    lab_profile_content: str = Field(default="", max_length=200_000)
    demo_mode: bool = False
    # Operator language for this engagement.  Worker prompts, agent summaries
    # and operator-facing next actions are authored in this language, so it is
    # captured at creation time instead of relying on the platform default.
    response_language: ResponseLanguage = "en-US"

    @field_validator("root_domains", "root_urls", "cidrs", "asns", "denied_patterns")
    @classmethod
    def strip_items(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(item.strip() for item in value if item.strip())

    @field_validator("allowed_methods")
    @classmethod
    def normalize_allowed_methods(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(dict.fromkeys(item.strip().upper() for item in value if item.strip()))


_LAB_PROFILE_DIR = Path("runtime/state/lab-profiles")


def _is_bare_ip(value: str) -> bool:
    import ipaddress  # noqa: PLC0415 - keep module import light

    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _looks_like_truncated_ip(value: str) -> bool:
    """``78.1`` and friends: dotted, every label numeric, not a whole IP."""

    labels = value.strip().strip(".").split(".")
    if len(labels) < 2 or len(labels) > 4:
        return False
    if not all(label.isdigit() and 0 <= int(label) <= 255 for label in labels):
        return False
    return not _is_bare_ip(value)


def _is_domain_name(value: str) -> bool:
    # Case and a trailing root dot are normal spellings (the snapshot normalises
    # both), so they must not be treated as malformed.
    candidate = value.strip().rstrip(".").lower()
    if not candidate or len(candidate) > 253:
        return False
    labels = candidate.split(".")
    # A canonical root domain needs at least one dot and an alphabetic TLD; a
    # single-label host ("localhost") or an all-numeric dotted string ("78.1")
    # is not a domain and must be given as a URL or a CIDR instead.
    if len(labels) < 2:
        return False
    if all(label.isdigit() for label in labels):
        return False
    if not labels[-1].isalpha() or len(labels[-1]) < 2:
        return False
    for label in labels:
        if not label or len(label) > 63:
            return False
        if label[0] == "-" or label[-1] == "-":
            return False
        if not all(char.isalnum() or char == "-" for char in label):
            return False
    return True


def _is_http_url(value: str) -> bool:
    from urllib.parse import urlparse  # noqa: PLC0415 - keep module import light

    try:
        parsed = urlparse(value)
        port = parsed.port
    except ValueError:
        return False
    if parsed.scheme not in {"http", "https"}:
        return False
    if not parsed.hostname:
        return False
    return not (
        parsed.hostname.split(".")[-1].isdigit()
        and port is None
        and parsed.path in {"", "/"}
    )


def _is_canonical_cidr(value: str) -> bool:
    import ipaddress  # noqa: PLC0415 - keep module import light

    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return False
    return "/" in value and str(network) == value.strip()


def _is_asn(value: str) -> bool:
    candidate = value.strip().upper()
    if candidate.startswith("AS"):
        candidate = candidate[2:]
    return candidate.isdigit()


def target_shape_problems(
    *,
    root_domains: tuple[str, ...] = (),
    root_urls: tuple[str, ...] = (),
    cidrs: tuple[str, ...] = (),
    asns: tuple[str, ...] = (),
) -> tuple[str, ...]:
    """P3: reject target roots whose shape silently guts the assessment.

    A run authorized with a host-only root plus a truncated IP (``78.1``) while
    the usable entry point was a URL on a non-default port looks authorized but
    produces a handful of assets: a bare IP has no scheme or port and a
    truncated IP is not a target at all.  These problems are readable sentences
    the operator (and the Web console) can act on.
    """

    problems: list[str] = []
    for value in root_urls:
        if not _is_http_url(value):
            problems.append(
                f"'{value}' 不是规范 URL：请给出带 scheme 与主机（可选端口）的形式，"
                f"例如 http://{value}/ 或 https://{value}:8443/。"
            )
    for value in root_domains:
        # A bare IP is a supported direct-host target (the Host flow takes an
        # exact /32), so it is a warning, not an error -- see
        # target_shape_warnings().  A truncated IP or a malformed domain, by
        # contrast, was never usable: it only looked like authorization.
        if _looks_like_truncated_ip(value):
            problems.append(
                f"'{value}' 不是规范域名或 IP：看起来是被截断的 IP，请给出完整 URL（scheme+host+端口）"
                f"或 CIDR。"
            )
        elif not _is_bare_ip(value) and not _is_domain_name(value):
            problems.append(
                f"'{value}' 不是规范域名：域名必须是点分 labels（如 example.com）；"
                f"单标签主机请用 URL 形式，网段请用 CIDR 形式。"
            )
    for value in cidrs:
        if not _is_canonical_cidr(value):
            problems.append(
                f"'{value}' 不是规范 CIDR：请给出 network/prefix（如 10.0.0.0/24），"
                f"单主机请用带有端口的 URL。"
            )
    for value in asns:
        if not _is_asn(value):
            problems.append(f"'{value}' 不是规范 ASN：请给出 AS15169 或 15169 形式。")
    return tuple(dict.fromkeys(problems))


def target_shape_warnings(
    *,
    root_domains: tuple[str, ...] = (),
    root_urls: tuple[str, ...] = (),
    cidrs: tuple[str, ...] = (),
    asns: tuple[str, ...] = (),
) -> tuple[str, ...]:
    """P3 hints that do not block a legitimate flow (e.g. direct-host testing).

    A bare IP is allowed -- the Host flow targets an exact /32 -- but when it is
    the *only* target the operator gets told what that costs: the Web surface
    (the thing Stage 1 enumerates) has no scheme and no port, so the asset list
    stays tiny even though the real entry point was a URL on a non-default port.
    """

    hints: list[str] = []
    bare_roots = tuple(value for value in root_domains if _is_bare_ip(value))
    host_only = bare_roots and len(bare_roots) == len(root_domains)
    # The intake path turns an exact IP target into a single-host CIDR, so a
    # /32-only scope is the same situation and deserves the same hint.
    host_route_cidrs = bool(cidrs) and all(
        str(value).endswith(("/32", "/128")) for value in cidrs
    )
    if not root_urls and not asns and (host_only or (host_route_cidrs and not root_domains)):
        sample = bare_roots[0] if bare_roots else str(cidrs[0]).split("/")[0]
        hints.append(
            f"目标只给了裸 IP（{sample}）：建议补充端口或 scheme"
            f"（例如 http://{sample}:9100/）或明确网段（CIDR），"
            "否则 Web surface / Stage 1 只能枚举出极少数资产。"
        )
    return tuple(dict.fromkeys(hints))


def create_scope_policy_snapshot(request: EngagementCreateRequest) -> ScopePolicySnapshot:
    problems = target_shape_problems(
        root_domains=request.root_domains,
        root_urls=request.root_urls,
        cidrs=request.cidrs,
        asns=request.asns,
    )
    if problems:
        raise ValueError("target roots are not canonical: " + " | ".join(problems))
    allowed_roots = _normalized_allowed_roots(request)
    if not allowed_roots:
        raise ValueError("engagement requires at least one root_domain, cidr, or asn")
    return ScopePolicySnapshot(
        snapshot_id=f"scope_{uuid4().hex}",
        engagement_id=request.engagement_id,
        allowed_roots=allowed_roots,
        denied_patterns=tuple(sorted(set(request.denied_patterns))),
        risk_mode=request.risk_mode,
        quotas=request.quotas,
        proof_channels=tuple(sorted(set(item.strip() for item in request.proof_channels if item.strip()))),
        benchmark_mode=request.benchmark_mode,
        benchmark_adapter=request.benchmark_adapter,
        roe_notes=request.roe_notes.strip(),
        objectives=request.objectives.strip(),
        lab_profile_ref=_resolve_lab_profile_ref(request),
        title=request.title.strip(),
    )


def _resolve_lab_profile_ref(request: EngagementCreateRequest) -> str:
    """Resolve the optional per-project lab profile reference.

    Either the operator uploads a YAML profile inline (``lab_profile_content``),
    in which case we persist it under ``runtime/state/lab-profiles`` and return a
    stable relative path, or they select an existing profile under ``configs/``
    or ``runtime/state/lab-profiles`` via ``lab_profile_ref``.
    """
    content = request.lab_profile_content.strip()
    if content:
        try:
            import yaml  # noqa: PLC0415 - local import keeps startup light
            parsed = yaml.safe_load(content)
        except Exception as exc:  # noqa: BLE001 - wrap for a clean API error
            raise ValueError(f"lab_profile_content is not valid YAML: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError("lab_profile_content must be a YAML mapping")
        _LAB_PROFILE_DIR.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()[:16]
        target = _LAB_PROFILE_DIR / f"{digest}.yaml"
        target.write_text(content, encoding="utf-8")
        return _relative_to_cwd(target)

    ref = request.lab_profile_ref.strip()
    if not ref:
        return ""
    path = Path(ref)
    if not path.is_file():
        raise ValueError(f"lab_profile_ref does not exist: {ref}")
    resolved = path.resolve()
    allowed_roots = (_LAB_PROFILE_DIR.resolve(), Path("configs").resolve())
    if not any(resolved == root or root in resolved.parents for root in allowed_roots):
        raise ValueError("lab_profile_ref must point under configs/ or runtime/state/lab-profiles/")
    return _relative_to_cwd(resolved)


def _relative_to_cwd(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(Path.cwd().resolve()))
    except ValueError as exc:
        raise ValueError(f"lab profile path must be inside the workspace: {path}") from exc


def _normalized_allowed_roots(request: EngagementCreateRequest) -> tuple[str, ...]:
    roots: list[str] = []
    roots.extend(normalize_asset_value(AssetType.ROOT_DOMAIN, value) for value in request.root_domains)
    roots.extend(normalize_asset_value(AssetType.URL, value) for value in request.root_urls)
    roots.extend(normalize_asset_value(AssetType.CIDR, value) for value in request.cidrs)
    roots.extend(normalize_asset_value(AssetType.ASN, value) for value in request.asns)
    return tuple(sorted(set(roots)))


def classify_scope_roots(
    roots: Sequence[str],
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    """Validate and classify product scope roots into EngagementCreateRequest fields."""

    root_domains: list[str] = []
    root_urls: list[str] = []
    cidrs: list[str] = []
    asns: list[str] = []
    for raw in roots:
        value = str(raw or "").strip()
        if not value:
            continue
        upper = value.upper()
        if "://" in value:
            root_urls.append(value)
        elif (upper.startswith("AS") and upper[2:].isdigit()) or value.isdigit():
            asns.append(value)
        elif "/" in value:
            cidrs.append(value)
        else:
            root_domains.append(value)
    problems = target_shape_problems(
        root_domains=tuple(root_domains),
        root_urls=tuple(root_urls),
        cidrs=tuple(cidrs),
        asns=tuple(asns),
    )
    if problems:
        raise ValueError("target roots are not canonical: " + " | ".join(problems))
    normalized_domains = tuple(
        sorted(set(normalize_asset_value(AssetType.ROOT_DOMAIN, value) for value in root_domains))
    )
    normalized_urls = tuple(
        sorted(set(normalize_asset_value(AssetType.URL, value) for value in root_urls))
    )
    normalized_cidrs = tuple(
        sorted(set(normalize_asset_value(AssetType.CIDR, value) for value in cidrs))
    )
    normalized_asns = tuple(
        sorted(set(normalize_asset_value(AssetType.ASN, value) for value in asns))
    )
    return normalized_domains, normalized_urls, normalized_cidrs, normalized_asns


def normalize_scope_roots(roots: Sequence[str]) -> tuple[str, ...]:
    classified = classify_scope_roots(roots)
    return tuple(sorted(set(item for group in classified for item in group)))
