from __future__ import annotations

import hashlib
from datetime import datetime
from pathlib import Path
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from netsec_v2_contracts import LayeredQuotas, RiskMode, ScopePolicySnapshot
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
    candidate = value.strip().rstrip(".")
    if not candidate or len(candidate) > 253 or candidate != value.strip():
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

    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"}:
        return False
    if not parsed.hostname:
        return False
    return not (parsed.hostname.split(".")[-1].isdigit() and parsed.port is None and parsed.path in {"", "/"})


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

    The recorded acceptance run was authorized with
    ``allowed_roots = ['192.168.78.1', '192.168.78.1/32', '78.1']`` while the
    usable entry point was ``http://192.168.78.1:9100/login.php``: a bare IP
    (no scheme, no port) and a truncated IP look like authorization but produce
    a 4-asset surface.  These problems are readable sentences the operator (and
    the Web console) can act on.
    """

    problems: list[str] = []
    for value in root_urls:
        if not _is_http_url(value):
            problems.append(
                f"'{value}' 不是规范 URL：请给出带 scheme 与主机（可选端口）的形式，"
                f"例如 http://{value}/ 或 https://{value}:8443/。"
            )
    for value in root_domains:
        if _is_bare_ip(value):
            problems.append(
                f"'{value}' 是裸 IP：请改给带 scheme 与端口的 URL（如 http://{value}:9100/）"
                f"或 CIDR（{value}/32）；裸 IP 不能作为唯一目标。"
            )
        elif _looks_like_truncated_ip(value):
            problems.append(
                f"'{value}' 不是规范域名或 IP：看起来是被截断的 IP，请给出完整 URL（scheme+host+端口）"
                f"或 CIDR。"
            )
        elif not _is_domain_name(value):
            problems.append(
                f"'{value}' 不是规范域名：域名必须是点分 labels（如 example.com）；"
                f"单标签主机请用 URL 形式，网段请用 CIDR 形式。"
            )
    for value in cidrs:
        if not _is_canonical_cidr(value):
            problems.append(
                f"'{value}' 不是规范 CIDR：请给出 network/prefix（如 192.168.78.0/24），"
                f"单主机请用带有端口的 URL。"
            )
    for value in asns:
        if not _is_asn(value):
            problems.append(f"'{value}' 不是规范 ASN：请给出 AS15169 或 15169 形式。")
    provided = bool(root_domains or root_urls or cidrs or asns)
    if provided and root_domains and not root_urls and not cidrs and not asns and all(
        _is_bare_ip(value) for value in root_domains
    ):
        problems.append(
            "裸 IP 不能作为唯一目标：请补充端口或 scheme（例如 http://192.168.78.1:9100/login.php），"
            "否则只会枚举出极少数资产。"
        )
    return tuple(dict.fromkeys(problems))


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
