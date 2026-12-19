"""Stage 1 ASM depth: recon plan, lane routing and the depth-gate state machine.

This module is the deterministic core of the ASM depth workstream.  It is
deliberately free of I/O so the invariants can be tested directly:

* ``build_recon_plan`` turns the observable scope shape plus an (optional)
  model/operator decision into an auditable plan.  The model picks the
  intensity; a deterministic floor and ceiling bound it, so "give me a domain"
  can never silently degrade into a URL-sized scan and an authorised root can
  never be expanded into unauthorised address space.
* ``route_asset_lanes`` implements the per-object split (domain / web /
  service-port / cloud-CDN / organisation-ASN).  Classification is driven by
  deterministic signals first (HTTP response, CDN verdict, open ports,
  certificate/DNS evidence) and only falls back to the model when the signals
  are inconclusive -- in which case the criterion is recorded.
* ``AsmDepthMachine`` is the internal state machine of the single persistent
  ASM run-agent (one task per engagement, mirroring the Host 1.3A invariant,
  not one task per node).  Its three depth gates each have to produce *either*
  evidence *or* an explicit skip with a reason; a silent skip is a contract
  violation.

ASM stops at L4: it produces hypotheses with evidence criteria.  Confirming
them is the Host stage's job, which is why ``Hypothesis.origin`` exists.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress
import re
from typing import Any, Iterable, Literal, Sequence

from pydantic import BaseModel, ConfigDict, Field

from .endpoint_coverage import build_endpoint_coverage

ReconIntensity = Literal["direct", "standard", "deep"]

#: Highest support a Stage 1 hypothesis may claim.  Mirrors
#: ``netsec_v2_contracts.models.ASM_EVIDENCE_LEVEL_CEILING``; a unit test pins
#: the two together so the contract and the state machine cannot drift.
ASM_EVIDENCE_LEVEL_CEILING = "l4_hypothesis"

_INTENSITY_RANK: dict[str, int] = {"direct": 0, "standard": 1, "deep": 2}

# Upper bound on ASM run-agents for one engagement.  The plan decides the
# granularity; this ceiling stops "intelligent" fan-out from becoming a cost
# explosion.
ASM_MAX_RUN_AGENTS = 8

#: The five Stage 1 lanes.  Lanes are fixed (part of the contract); which ones
#: run, with what parameters and how results are read, is the agent's decision.
ASM_LANES: tuple[str, ...] = ("domain", "web", "service_port", "cloud_cdn", "org_asn")

LANE_TITLES: dict[str, str] = {
    "domain": "域/子域 lane",
    "web": "Web lane",
    "service_port": "服务/端口 lane",
    "cloud_cdn": "云·CDN lane",
    "org_asn": "组织/ASN lane",
}

#: Channel -> lane + tier.  M = runs whenever its node executes, A = switched on
#: by the plan's intensity, O = the model may pick it up on demand.
RECON_CHANNELS: dict[str, tuple[str, str]] = {
    "passive_subdomains": ("domain", "M"),
    "dns_ownership": ("domain", "M"),
    "certificate_transparency": ("domain", "M"),
    "active_subdomain_bruteforce": ("domain", "A"),
    "permutation_words": ("domain", "A"),
    "web_fingerprint": ("web", "M"),
    "tls_fingerprint": ("web", "M"),
    "cdn_waf_detection": ("web", "M"),
    "endpoint_crawl": ("web", "A"),
    "safe_templates": ("web", "A"),
    "passive_url_archive": ("web", "O"),
    "liveness_sweep": ("service_port", "A"),
    "top_ports": ("service_port", "A"),
    "light_service_id": ("service_port", "A"),
    "cdn_origin_lookup": ("cloud_cdn", "A"),
    "cloud_asset_inventory": ("cloud_cdn", "O"),
    "asn_cidr_expansion": ("org_asn", "A"),
    "related_tld_lookup": ("org_asn", "O"),
}

_CHANNEL_TIER_ORDER = {"M": 0, "A": 1, "O": 2}

#: Channel -> the tool that implements it.  Protocol vocabulary only: a channel
#: is a *kind of fact to establish* ("which subdomains exist", "which ports are
#: open") and this names the adapter that establishes it.  Without it
#: ``channels_required`` was a list of nouns the model could not act on -- the
# ASM run-agent's tool surface had no enumeration tools at all.
RECON_CHANNEL_TOOLS: dict[str, str] = {
    "passive_subdomains": "subfinder_passive",
    "dns_ownership": "dnsx_probe",
    "certificate_transparency": "amass_passive",
    "active_subdomain_bruteforce": "shuffledns_bruteforce",
    "permutation_words": "alterx_generate",
    "web_fingerprint": "httpx_probe",
    "tls_fingerprint": "tlsx_probe",
    "cdn_waf_detection": "cdncheck_probe",
    "endpoint_crawl": "katana_crawl",
    "safe_templates": "nuclei_fingerprint",
    "passive_url_archive": "urlfinder_extract",
    "liveness_sweep": "httpx_probe",
    "top_ports": "naabu_top_ports",
    "light_service_id": "nmap_service_scan",
    "cdn_origin_lookup": "cdncheck_probe",
    "cloud_asset_inventory": "cloudlist_assets",
    "asn_cidr_expansion": "asnmap_lookup",
    "related_tld_lookup": "tldfinder_lookup",
}


def recon_channels_with_tools(plan: ReconPlan | None) -> list[dict[str, str]]:
    """The plan's required channels, each with the tool that establishes it."""

    if plan is None:
        return []
    rows: list[dict[str, str]] = []
    for channel in plan.channels_required:
        lane, tier = RECON_CHANNELS.get(channel, ("", ""))
        rows.append(
            {
                "channel": channel,
                "lane": lane,
                "tier": tier,
                # Empty when no adapter implements it yet: the model may still
                # pick a tool itself, but it is told the gap instead of guessing.
                "tool": RECON_CHANNEL_TOOLS.get(channel, ""),
            }
        )
    return rows


def recon_channel_tool_ids(plan: ReconPlan | None) -> tuple[str, ...]:
    """Tool ids the plan's required channels need, de-duplicated and ordered."""

    seen: list[str] = []
    for row in recon_channels_with_tools(plan):
        tool = row["tool"]
        if tool and tool not in seen:
            seen.append(tool)
    return tuple(seen)


class ChannelsSkipped(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    channel: str = Field(min_length=1)
    reason: str = Field(min_length=1)
    # Stable machine code so a UI can localize the reason while the audit keeps
    # the exact text the plan recorded.
    reason_code: str = ""


class ReconPlan(BaseModel):
    """Auditable Stage 1 plan: how deep, over which lanes, and what was skipped."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    intensity: ReconIntensity
    floor_intensity: ReconIntensity
    lanes_required: tuple[str, ...]
    channels_required: tuple[str, ...]
    channels_skipped: tuple[ChannelsSkipped, ...] = ()
    max_run_agents: int = Field(default=1, ge=0, le=ASM_MAX_RUN_AGENTS)
    rationale: str = ""
    decided_by: Literal["model", "operator", "floor"] = "floor"

    def channel_lanes(self) -> dict[str, str]:
        return {channel: RECON_CHANNELS[channel][0] for channel in self.channels_required if channel in RECON_CHANNELS}


@dataclass(frozen=True)
class ScopeShape:
    """Observable facts about the authorised scope (no target-specific rules)."""

    has_url: bool = False
    has_domain: bool = False
    has_ip: bool = False
    has_cidr: bool = False
    has_asn_or_org: bool = False
    amount: int = 1
    cloud_credentials_available: bool = False

    def floor_intensity(self) -> ReconIntensity:
        # Floor by observable scope shape only.  The same code therefore yields
        # `direct` for a single URL and `deep` for an organisation -- a
        # mechanism, not two code paths.
        if self.has_asn_or_org or self.has_cidr:
            return "deep"
        if self.has_domain:
            return "standard"
        return "direct"


def cidr_is_a_range(value: str) -> bool:
    """True only for a CIDR that spans more than one address.

    A bare ``/32`` (or ``/128``) is a single host, not a range: the operator
    scope of a single-URL engagement often carries the target as ``ip/32``, and
    treating that as "an organisation" wrongly forced the deepest plan and the
    organisation/ASN lane for a one-host lab scope.
    """

    text = str(value or "").strip()
    if "/" not in text:
        return False
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return False
    return network.num_addresses > 1


def asm_scope_shape(engagement: Any, assets: Sequence[Any]) -> ScopeShape:
    """Classify an authorised scope from target values, never asset labels."""

    roots = tuple(
        str(root or "")
        for root in (getattr(engagement.scope_snapshot, "allowed_roots", ()) or ())
    )
    values = [str(getattr(asset, "value", "") or "") for asset in assets] + list(roots)
    return ScopeShape(
        has_url=any(value.startswith(("http://", "https://")) for value in values),
        has_domain=any(_looks_like_domain(value) for value in values),
        has_ip=any(_looks_like_ip_literal(value) for value in values),
        has_cidr=any(cidr_is_a_range(value) for value in values),
        has_asn_or_org=any(
            value.strip().lower().startswith(("as", "asn"))
            and value.strip()[2:].isdigit()
            for value in values
        ),
        amount=len(assets) or 1,
    )


def _host_part(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0]
    if text.startswith("["):
        return text.split("]", 1)[0].lstrip("[")
    if text.count(":") == 1:
        text = text.split(":", 1)[0]
    return text


def _looks_like_domain(value: str) -> bool:
    host = _host_part(value)
    if not host or _looks_like_ip_literal(host) or "/" in host or " " in host:
        return False
    return "." in host and not host.replace(".", "").isdigit()


def _looks_like_ip_literal(value: str) -> bool:
    text = _host_part(value)
    if not text:
        return False
    host = text.split("/")[0].split(":")[0]
    parts = host.split(".")
    if len(parts) == 4 and all(
        part.isdigit() and 0 <= int(part) <= 255 for part in parts
    ):
        return True
    return ":" in text and all(char in "0123456789abcdefABCDEF:" for char in text)


def _clamp_intensity(value: str, floor: ReconIntensity) -> ReconIntensity:
    normalized = str(value or "").strip().lower()
    if normalized not in _INTENSITY_RANK:
        return floor
    if _INTENSITY_RANK[normalized] < _INTENSITY_RANK[floor]:
        return floor
    return normalized  # type: ignore[return-value]


def build_recon_plan(
    shape: ScopeShape,
    *,
    requested_intensity: str | None = None,
    requested_channels: Sequence[str] = (),
    rationale: str = "",
    decided_by: Literal["model", "operator", "floor"] = "model",
) -> ReconPlan:
    """Build the Stage 1 plan with a deterministic floor and ceiling.

    ``requested_intensity`` is the model's (or operator's) choice; it may raise
    the intensity but never lower it below the observable floor.  Channels are
    selected by tier: every M-tier channel for a required lane runs, A-tier
    channels are gated by the intensity, O-tier channels have to be requested
    explicitly.  The ceiling is expressed by which lanes can be required at all:
    the organisation/ASN lane needs ASN/CIDR/domain scope, and the cloud lane
    needs a CDN verdict or configured cloud credentials.
    """

    floor = shape.floor_intensity()
    if requested_intensity and str(requested_intensity).strip().lower() not in _INTENSITY_RANK:
        requested_intensity = None
    intensity = _clamp_intensity(requested_intensity or "", floor)
    if requested_intensity and _INTENSITY_RANK.get(str(requested_intensity).lower(), -1) < _INTENSITY_RANK[floor]:
        decided_by = "floor"

    # A single URL is a Web-lane target: the design's benchmark/single-site
    # case must not spin up DNS/subdomain enumeration just because the URL
    # contains a hostname.
    lanes: list[str] = ["domain"] if shape.has_domain else []
    if shape.has_url or shape.has_domain or shape.has_ip or shape.has_cidr:
        lanes.append("web")
    if shape.has_ip or shape.has_cidr:
        lanes.append("service_port")
    if shape.cloud_credentials_available:
        lanes.append("cloud_cdn")
    if intensity == "deep" and (shape.has_asn_or_org or shape.has_cidr or shape.has_domain):
        lanes.append("org_asn")
    # de-dup, keep the canonical lane order so the plan is deterministic.
    lanes = [lane for lane in ASM_LANES if lane in set(lanes)]

    requested = {str(channel).strip() for channel in requested_channels if str(channel).strip()}
    required: list[str] = []
    skipped: list[ChannelsSkipped] = []
    for channel, (lane, tier) in RECON_CHANNELS.items():
        if lane not in lanes:
            skipped.append(
                ChannelsSkipped(channel=channel, reason=f"lane {lane!r} is not required by this plan", reason_code="lane_not_required")
            )
            continue
        if tier == "M":
            required.append(channel)
            continue
        if tier == "A":
            if lane == "cloud_cdn" and not shape.cloud_credentials_available:
                # CDN origin lookup is driven by a CDN verdict rather than by
                # credentials, so it stays available; the cloud inventory does
                # not.
                if channel == "cloud_asset_inventory":
                    skipped.append(
                        ChannelsSkipped(channel=channel, reason="no cloud credentials configured", reason_code="no_cloud_credentials")
                    )
                    continue
                required.append(channel)
                continue
            if lane == "org_asn" and intensity != "deep":
                skipped.append(
                    ChannelsSkipped(channel=channel, reason=f"intensity {intensity!r} is below 'deep'", reason_code="intensity_below_deep")
                )
                continue
            if lane == "service_port" and intensity == "direct" and channel == "liveness_sweep":
                skipped.append(
                    ChannelsSkipped(channel=channel, reason="direct intensity keeps a single-target liveness check only", reason_code="single_target_liveness_only")
                )
                continue
            required.append(channel)
            continue
        if channel in requested:
            required.append(channel)
        else:
            skipped.append(
                ChannelsSkipped(channel=channel, reason="optional channel not requested by the plan", reason_code="optional_not_requested")
            )

    required.sort(key=lambda name: (_CHANNEL_TIER_ORDER[RECON_CHANNELS[name][1]], name))
    return ReconPlan(
        intensity=intensity,
        floor_intensity=floor,
        lanes_required=tuple(lanes),
        channels_required=tuple(required),
        channels_skipped=tuple(skipped),
        max_run_agents=asm_run_agent_count(shape.amount),
        rationale=rationale or _default_rationale(shape, intensity),
        decided_by=decided_by,
    )


def _default_rationale(shape: ScopeShape, intensity: ReconIntensity) -> str:
    facts = []
    if shape.has_url:
        facts.append("url")
    if shape.has_domain:
        facts.append("domain")
    if shape.has_ip:
        facts.append("ip")
    if shape.has_cidr:
        facts.append("cidr")
    if shape.has_asn_or_org:
        facts.append("asn_or_org")
    return (
        f"scope shape {'+'.join(facts) or 'unknown'} with {shape.amount} asset(s) "
        f"implies at least {shape.floor_intensity()!r}; running at {intensity!r}."
    )


def asm_run_agent_count(asset_count: int) -> int:
    """N = min(asset count, 8): the plan decides granularity, this caps it."""

    try:
        count = int(asset_count)
    except (TypeError, ValueError):
        return 0
    return max(0, min(count, ASM_MAX_RUN_AGENTS))


# --- lane routing -----------------------------------------------------------


@dataclass(frozen=True)
class AssetObservation:
    """Deterministic observations used to classify one asset into lanes."""

    asset_id: str
    value: str
    asset_type: str
    http_responded: bool | None = None
    resolved: bool | None = None
    cdn_detected: bool = False
    open_ports: tuple[int, ...] = ()
    service_banner: bool = False
    web_fingerprint: bool = False


@dataclass(frozen=True)
class LaneRouting:
    assignments: dict[str, tuple[str, ...]] = field(default_factory=dict)
    no_response: tuple[str, ...] = ()
    criteria: dict[str, str] = field(default_factory=dict)

    def lanes_for(self, asset_id: str) -> tuple[str, ...]:
        return tuple(
            lane for lane in ASM_LANES if asset_id in self.assignments.get(lane, ())
        )


def route_asset_lanes(observations: Iterable[AssetObservation]) -> LaneRouting:
    """Split assets across the five lanes from deterministic signals.

    Rules:

    * a domain/subdomain goes to the domain lane, and to the web lane only when
      it actually answered;
    * a URL or any HTTP response goes to the web lane;
    * a bare IP / service goes to the service/port lane and does **not** enter
      the web lane unless it answered on a Web port;
    * a CDN verdict adds the cloud/CDN lane so the origin can be looked for
      instead of treating the CDN edge as the target;
    * an asset with no response is recorded as ``no_response`` and is kept out
      of the web lane, so the agent neither spins nor invents findings.
    """

    lanes: dict[str, list[str]] = {lane: [] for lane in ASM_LANES}
    criteria: dict[str, str] = {}
    no_response: list[str] = []

    for observation in observations:
        asset_id = observation.asset_id
        asset_type = (observation.asset_type or "").strip().lower()
        responded = observation.http_responded is True
        resolved = observation.resolved
        is_domain = asset_type in {"root_domain", "subdomain", "domain"}
        is_url = asset_type == "url"
        is_ip_or_service = asset_type in {"ip", "service", "host", "ip_range", "cidr"}

        reasons: list[str] = []
        if is_domain:
            lanes["domain"].append(asset_id)
            reasons.append("asset_type=domain")
        if is_url:
            lanes["web"].append(asset_id)
            reasons.append("asset_type=url")
        if is_ip_or_service:
            lanes["service_port"].append(asset_id)
            reasons.append("asset_type=ip/service")

        if responded:
            if asset_id not in lanes["web"]:
                lanes["web"].append(asset_id)
            reasons.append("http_responded=true")
        elif resolved is False and not is_url:
            if asset_id not in no_response:
                no_response.append(asset_id)
            reasons.append("no_response=true")
        elif is_domain and not responded and observation.http_responded is False:
            if asset_id not in no_response:
                no_response.append(asset_id)
            reasons.append("no_response=true")

        if observation.cdn_detected:
            lanes["cloud_cdn"].append(asset_id)
            reasons.append("cdn_detected=true")
        if observation.open_ports or observation.service_banner:
            if asset_id not in lanes["service_port"]:
                lanes["service_port"].append(asset_id)
            reasons.append("open_ports/service_banner")

        criteria[asset_id] = "; ".join(reasons) or "insufficient deterministic signal"

    # A `no_response` asset must not be probed as if it were a live Web asset.
    web_lane = {asset_id for asset_id in lanes["web"] if asset_id not in set(no_response)}
    lanes["web"] = [asset_id for asset_id in lanes["web"] if asset_id in web_lane]

    return LaneRouting(
        assignments={lane: tuple(dict.fromkeys(ids)) for lane, ids in lanes.items() if ids},
        no_response=tuple(no_response),
        criteria=criteria,
    )


# --- depth-gate state machine ----------------------------------------------

#: The ASM run-agent's internal node sequence.  One persistent run-agent walks
#: this per claim (see ASM_RUN_AGENT_INVARIANT); it is NOT one task per node.
ASM_STAGE_NODES: tuple[str, ...] = (
    "asset_classification",
    "lane_routing",
    "lane_execution",
    "ownership_boundary",
    "exposure_modeling",
    "hypothesis_authoring",
)

#: Gates that must produce evidence or an explicit skip + reason.
ASM_DEPTH_GATES: tuple[str, ...] = (
    "ownership_boundary",
    "exposure_modeling",
    "hypothesis_authoring",
)

ASM_RUN_AGENT_INVARIANT = (
    "One engagement has exactly one persistent ASM run-agent task; the nodes in "
    "ASM_STAGE_NODES are its internal state machine, advanced one step per "
    "claim.  The plan's max_run_agents is an upper bound on parallel asset "
    "groups, never on tasks-per-node."
)

# --- run-agent task identity ------------------------------------------------
#
# The ASM run-agent reuses the Stage 1 `web_surface` worker kind so the existing
# worker pool can claim it without a new worker-kind contract; its identity as
# the ASM run-agent is its own metadata flag. Budget, lease, heartbeat and
# checkpoint handling are the shared Agent Runtime ones.
ASM_RUN_AGENT_SOURCE = "asm_depth_run_agent_bootstrap"
ASM_RUN_AGENT_METADATA_FLAG = "asm_depth_run_agent"
ASM_RUN_AGENT_WORKER_KIND = "web_surface"
ASM_RUN_AGENT_ROLE = "web_asset_intelligence"
ASM_RUN_AGENT_TITLE = "ASM Depth Run Agent"
ASM_RUN_AGENT_PRIORITY = 100
#: The run-agent's objective, stated once: the materializer and the redispatch
#: path both hand it to a worker, and two copies drift (the reason this file
#: keeps one home per fact).
ASM_RUN_AGENT_OBJECTIVE = (
    "Map the approved assets to Stage 1 depth: route them across the domain/web/"
    "service-port/cloud-CDN/organisation lanes, then pass the ownership, exposure and "
    "hypothesis gates with evidence or an explicit skip reason."
)
#: Emitted once per internal-node advance; carries the whole durable state so a
#: restart can rebuild it without replaying every intermediate step.
ASM_DEPTH_STATE_EVENT = "asm_depth.state_advanced"
#: Statuses in which the run-agent may be claimed by a worker.
ASM_RUN_AGENT_CLAIMABLE_STATUSES = frozenset({"planned", "ready", "running"})
#: Statuses that mean "this generation is no longer the run-agent".
ASM_RUN_AGENT_SUPERSEDED_STATUSES = frozenset({"cancelled", "completed", "failed"})


def asm_run_agent_task_id(engagement_id: str) -> str:
    """Stable id so concurrent materializations cannot create two run-agents."""

    return f"asm-depth-run-agent::{engagement_id}"


def select_asm_run_agent_tasks(tasks: Iterable[Any]) -> tuple[Any, ...]:
    """Every task that claims to be *the* ASM run-agent (durable, not a projection).

    The invariant is enforced by identity, so a re-materialization has to reuse
    the existing task instead of adding a second claimable execution unit.
    """

    selected = [
        task
        for task in tasks
        if isinstance(getattr(task, "metadata", None), dict)
        and bool(task.metadata.get(ASM_RUN_AGENT_METADATA_FLAG))
    ]
    return tuple(sorted(selected, key=lambda task: (-int(getattr(task, "priority", 0) or 0), getattr(task, "task_id", ""))))


def claimable_asm_run_agent_tasks(tasks: Iterable[Any]) -> tuple[Any, ...]:
    """ASM run-agent tasks a worker could still pick up (must be at most one)."""

    return tuple(
        task
        for task in select_asm_run_agent_tasks(tasks)
        if str(getattr(task, "status", "")) in ASM_RUN_AGENT_CLAIMABLE_STATUSES
    )


def select_asm_run_agent_generation(tasks: Iterable[Any]) -> Any | None:
    """The authoritative ASM run-agent generation.

    The Agent Runtime's repair path branches a failed task into a ``retry.*``
    task, and the branch inherits the run-agent metadata -- so after a failure
    several tasks can carry the flag at once.  Exactly one of them may be
    claimable; the newest non-superseded generation is it.
    """

    candidates = [
        task
        for task in select_asm_run_agent_tasks(tasks)
        if str(getattr(task, "status", "")) not in ASM_RUN_AGENT_SUPERSEDED_STATUSES
    ]
    if not candidates:
        return None
    return sorted(
        candidates,
        key=lambda task: (
            str(getattr(task, "created_at", "") or ""),
            int(getattr(task, "priority", 0) or 0),
            str(getattr(task, "task_id", "")),
        ),
        reverse=True,
    )[0]


def superseded_asm_run_agent_tasks(tasks: Iterable[Any]) -> tuple[Any, ...]:
    """Older generations that must not stay claimable alongside the current one."""

    authoritative = select_asm_run_agent_generation(tasks)
    return tuple(
        task
        for task in select_asm_run_agent_tasks(tasks)
        if authoritative is None or str(getattr(task, "task_id", "")) != str(getattr(authoritative, "task_id", ""))
    )


def claimable_asm_run_agent_conflicts(tasks: Iterable[Any]) -> tuple[Any, ...]:
    """Claimable generations beyond the authoritative one (the invariant's teeth).

    A leased generation is excluded: a worker is actively using it, so the
    repair path -- not this guard -- owns it.
    """

    authoritative = select_asm_run_agent_generation(tasks)
    authoritative_id = str(getattr(authoritative, "task_id", "")) if authoritative is not None else ""
    conflicts: list[Any] = []
    for task in claimable_asm_run_agent_tasks(tasks):
        if str(getattr(task, "task_id", "")) == authoritative_id:
            continue
        lease = getattr(task, "lease", None)
        if lease is not None and str(getattr(lease, "status", "")) == "active":
            continue
        conflicts.append(task)
    return tuple(conflicts)


def lease_is_live(lease: Any, *, now: datetime | None = None) -> bool:
    """True only for an unexpired active lease.

    A worker that dies mid-claim leaves ``status == "active"`` behind until the
    reaper runs (TTL is 30 minutes).  Trusting the status alone froze the ASM
    state machine for the rest of that window, so an expired lease is treated as
    released and the machine may advance.
    """

    if lease is None or str(getattr(lease, "status", "")) != "active":
        return False
    expires_at = getattr(lease, "expires_at", None)
    if expires_at is None:
        return True
    if isinstance(expires_at, str):
        try:
            expires_at = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
        except ValueError:
            return True
    if not isinstance(expires_at, datetime):
        return True
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    return expires_at > (now or datetime.now(timezone.utc))


def hypotheses_from_findings(
    findings: Iterable[Any],
    *,
    fallback_binding: str = "",
) -> list[dict[str, Any]]:
    """Turn Stage 1 candidate findings into L4 hypotheses for the Host handoff.

    This is the concrete ASM→Host artifact: instead of handing over "an asset
    that was assessed", ASM hands over testable claims with the criteria that
    would confirm or falsify them.  The finding's ``validation_plan`` becomes
    the suggested probe, so Host executes a work order rather than re-deriving
    one from scratch.
    """

    hypotheses: list[dict[str, Any]] = []
    for index, finding in enumerate(findings):
        finding_id = str(getattr(finding, "finding_id", "") or f"finding-{index}")
        url = str(getattr(finding, "url", "") or "")
        title = str(getattr(finding, "title", "") or "")
        category = str(getattr(finding, "category", "") or "unknown")
        plan = getattr(finding, "validation_plan", None)
        plan = plan if isinstance(plan, dict) else {}
        tool = str(plan.get("tool") or "")
        suggested = [tool] if tool else []
        criteria = [str(plan.get("notes") or "").strip()] if str(plan.get("notes") or "").strip() else []
        if not criteria:
            criteria = [f"a bounded probe confirms the {category} signal and its observation can be read back"]
        # Bind to a real target, never to an internal finding id: the asset page
        # must not surface internal identifiers as user-facing copy.  A
        # technology/WAF finding has no URL of its own, so it falls back to the
        # observed site URL when one is known.
        binding = (
            url
            or str(getattr(finding, "param", "") or "").strip()
            or str(fallback_binding or "").strip()
            or finding_id
        )
        # ``claim``/``evidence_criteria`` stay verbatim for audit; the *_code and
        # *_detail fields let the UI render a localized sentence instead of
        # showing the backend's English label to the operator.
        claim_detail = title.split(":", 1)[1].strip() if ":" in title else ""
        criteria_code = str(plan.get("channel_type") or "").strip() or "bounded_probe"
        hypotheses.append(
            {
                "hypothesis_id": f"asm-hyp-{finding_id}",
                "origin": "asm",
                "target_binding": binding,
                "claim": title or f"{category} candidate signal observed on {url or finding_id}",
                "claim_code": category,
                "claim_detail": claim_detail,
                "why": [
                    f"category={category}",
                    f"severity_signal={getattr(finding, 'severity_signal', 'unknown')}",
                    *(
                        [f"channel_type={getattr(finding, 'channel_type', '')}"]
                        if getattr(finding, "channel_type", "")
                        else []
                    ),
                ],
                "evidence_criteria": criteria,
                "criteria_code": criteria_code,
                "falsification_criteria": [
                    f"the {category} signal cannot be reproduced by the bounded probe",
                ],
                "suggested_probes": suggested,
                "tools": suggested,
                "evidence_level": "l3_fingerprinted",
                "evidence_level_cap": ASM_EVIDENCE_LEVEL_CEILING,
                "evidence_refs": [
                    ref.model_dump(mode="json")
                    if hasattr(ref, "model_dump")
                    else ref
                    for ref in (getattr(finding, "evidence_refs", ()) or ())
                ],
                "provenance": {
                    "stage": "asm_depth_assessment",
                    "source_finding_id": finding_id,
                    "stage_cap": str(getattr(finding, "stage_cap", "") or ""),
                },
            }
        )
    return hypotheses


def asm_depth_task_metadata(state: AsmDepthState, plan: ReconPlan | None) -> dict[str, Any]:
    """Metadata carried by the run-agent task (what the worker and UI read)."""

    metadata: dict[str, Any] = {
        ASM_RUN_AGENT_METADATA_FLAG: True,
        "source": ASM_RUN_AGENT_SOURCE,
        "execution_owner": "agent_worker",
        "asm_depth_node": state.node,
        "asm_depth_intensity": state.intensity,
        "asm_depth_lanes": list(state.lanes_required),
        "asm_depth_lanes_completed": list(state.lanes_completed),
        "asm_depth_gates": [record.model_dump(mode="json") for record in state.gates],
        "asm_depth_hypotheses": [dict(item) for item in state.hypotheses],
        "asm_depth_complete": state.complete,
        "asm_depth_depth_status": state.depth_status,
        "asm_depth_gates_without_evidence": list(state.gates_without_evidence),
    }
    if plan is not None:
        metadata["recon_plan"] = plan.model_dump(mode="json")
        # The plan names channels; the model needs to know *what establishes
        # each one*, or the list is a set of nouns it cannot act on.
        metadata["recon_channels"] = recon_channels_with_tools(plan)
    return metadata


def asm_depth_state_from_task_metadata(
    metadata: Any,
    *,
    engagement_id: str = "",
    plan: ReconPlan | None = None,
) -> AsmDepthState | None:
    """Rebuild the state machine from a run-agent task's metadata.

    The advance event is written only once the machine moves, so the *initial*
    state exists solely on the task.  Without this rebuild the materializer saw
    ``state is None`` on the first advance opportunity and never started the
    machine at all.
    """

    if not isinstance(metadata, dict) or not metadata.get(ASM_RUN_AGENT_METADATA_FLAG):
        return None
    gates: list[GateRecord] = []
    for raw in metadata.get("asm_depth_gates") or ():
        if not isinstance(raw, dict):
            continue
        try:
            gates.append(GateRecord.model_validate(raw))
        except ValueError:
            continue
    intensity = str(metadata.get("asm_depth_intensity") or (plan.intensity if plan else "direct"))
    if intensity not in _INTENSITY_RANK:
        intensity = plan.intensity if plan else "direct"
    lanes = tuple(str(lane) for lane in (metadata.get("asm_depth_lanes") or (plan.lanes_required if plan else ())))
    node = str(metadata.get("asm_depth_node") or ASM_STAGE_NODES[0])
    if node not in ASM_STAGE_NODES:
        node = ASM_STAGE_NODES[0]
    return AsmDepthState(
        engagement_id=engagement_id,
        intensity=intensity,  # type: ignore[arg-type]
        lanes_required=tuple(lane for lane in lanes if lane in ASM_LANES),
        lanes_completed=tuple(
            str(lane) for lane in (metadata.get("asm_depth_lanes_completed") or ()) if str(lane) in ASM_LANES
        ),
        node=node,
        gates=tuple(gates),
        hypotheses=tuple(
            item for item in (metadata.get("asm_depth_hypotheses") or ()) if isinstance(item, dict)
        ),
        complete=bool(metadata.get("asm_depth_complete")),
        gates_without_evidence=tuple(
            str(gate) for gate in (metadata.get("asm_depth_gates_without_evidence") or ())
        ),
        depth_status=str(
            metadata.get("asm_depth_depth_status")
            or ("complete" if metadata.get("asm_depth_complete") else "pending")
        ),
    )


# --- read model -------------------------------------------------------------

#: Lanes/gates a UI can render before the machine has reached them.
ASM_GATE_STATUSES = ("evidence", "skipped", "pending")

#: Bindings that are internal references rather than a target a user can read.
#: Mirrors the web app's ``isInternalId`` guard so a stored hypothesis whose
#: binding is an id (older runs, or a finding with no URL of its own) is
#: repaired at read time instead of leaking an identifier into the UI.
_INTERNAL_BINDING_RE = re.compile(
    r"^(?:finding_|candidate:|asm-|asset_|redirect:|hypothesis|reportdoc_|toolenv_|[0-9a-f]{24,}$)",
    re.IGNORECASE,
)


def _presentable_binding(value: str, fallback: str) -> str:
    text = str(value or "").strip()
    if not text:
        return fallback
    if _INTERNAL_BINDING_RE.match(text):
        return fallback
    return text


def _event_payload(event: Any) -> dict[str, Any]:
    """The event's own payload, envelope or not.

    Durable rows store the *envelope* (``event_type`` / ``payload`` / ids) and the
    content is one level down.  Reading ``event.payload`` directly made every ASM
    reader blind on real runs: the depth view reported "no ASM depth run-agent has
    been materialized" and every gate ``pending`` for r21 -- a run that had
    advanced the ladder twice (measured 2026-09-17, F48).  Both shapes are
    accepted so the in-memory tests and the durable rows agree.
    """

    payload = getattr(event, "payload", None)
    if not isinstance(payload, dict):
        return {}
    inner = payload.get("payload")
    return inner if isinstance(inner, dict) else payload


def _asm_run_agent_metadata_from_events(events: Sequence[Any]) -> dict[str, Any]:
    """Newest run-agent metadata seen in the event stream (created or updated)."""

    metadata: dict[str, Any] = {}
    for event in events:
        if str(getattr(event, "event_type", "")) not in {
            "agent_runtime.task_created",
            "agent_runtime.task_updated",
        }:
            continue
        payload = _event_payload(event)
        task = payload.get("task") if isinstance(payload.get("task"), dict) else None
        candidate = task.get("metadata") if task else payload.get("update", {}).get("metadata")
        if isinstance(candidate, dict) and candidate.get(ASM_RUN_AGENT_METADATA_FLAG):
            metadata = dict(candidate)
    return metadata


def _asm_advance_payload_from_events(events: Sequence[Any]) -> dict[str, Any]:
    for event in reversed(tuple(events)):
        if str(getattr(event, "event_type", "")) == ASM_DEPTH_STATE_EVENT:
            payload = _event_payload(event)
            if isinstance(payload.get("state"), dict):
                return payload
    return {}


#: Statuses that mean the run-agent is no longer able to produce a claim.
_RUN_AGENT_STOPPED_STATUSES = frozenset({"completed", "failed", "cancelled"})

#: A generation is one claiming opportunity.  The ladder has one rung per stage
#: node, so that is the natural cap: enough to walk every applicable rung, never
# "re-queued forever" -- a generation that produces no claim is not retried.
ASM_MAX_RUN_AGENT_GENERATIONS: int = len(ASM_STAGE_NODES)


def asm_applicable_unwalked_gates(state: AsmDepthState) -> tuple[str, ...]:
    """Depth gates this scope can answer that the run has not walked yet.

    The rung's applicability is the plan's question, not ours: ``ownership_boundary``
    is a domain/ASN question (inapplicable for a single URL), ``exposure_modeling``
    needs a web or service lane, ``hypothesis_authoring`` always applies.  When the
    plan is not known the rungs are reported as applicable rather than guessed away.
    """

    unwalked = [gate for gate in ASM_DEPTH_GATES if state.gate(gate) is None]
    lanes = {str(lane) for lane in (state.lanes_required or ())}
    if not lanes:
        return tuple(unwalked)
    return tuple(gate for gate in unwalked if _node_applies(gate, lanes)[0])


def asm_should_redispatch(
    *,
    state: AsmDepthState | None,
    authoritative_status: str,
    lease_live: bool,
    generation_count: int,
    max_generations: int = ASM_MAX_RUN_AGENT_GENERATIONS,
) -> tuple[bool, str]:
    """Whether the ladder needs another claiming opportunity, and why.

    Measured on r21: the run-agent was released ``completed`` after two claims
    while ``exposure_modeling`` was still an applicable rung, so the ladder could
    never advance again and the "ASM hypothesis -> Host" path never ran.  A new
    generation is opened only while the work is real: a rung the scope can answer
    remains, no claim is live, the current generation is terminal, and the cap has
    not been reached.
    """

    if state is None:
        return False, "there is no depth state to advance"
    if state.complete:
        return False, "the depth ladder is complete"
    applicable = asm_applicable_unwalked_gates(state)
    if not applicable:
        return False, "every applicable rung has been walked"
    if lease_live:
        return False, "a claim is still live"
    if str(authoritative_status or "") not in ASM_RUN_AGENT_SUPERSEDED_STATUSES:
        return False, f"generation status {authoritative_status or 'unknown'!r} is not terminal"
    if int(generation_count) >= int(max_generations):
        return False, f"generation cap {max_generations} reached"
    return True, (
        f"ladder incomplete at {state.node}; applicable rungs remain: "
        + ", ".join(applicable)
    )


def asm_run_agent_generation_task_id(engagement_id: str, generation: int) -> str:
    """Stable id for one claiming opportunity (generation 1 keeps the base id)."""

    base = asm_run_agent_task_id(engagement_id)
    return base if int(generation) <= 1 else f"{base}::gen{int(generation)}"


def asm_run_agent_generation_count(events: Sequence[Any]) -> int:
    """How many run-agent generations have been created (the redispatch reading)."""

    count = 0
    for event in events:
        if str(getattr(event, "event_type", "")) != "agent_runtime.task_created":
            continue
        payload = _event_payload(event)
        task = payload.get("task") if isinstance(payload.get("task"), dict) else {}
        task_id = str(task.get("task_id") or payload.get("task_id") or "")
        metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
        if task_id.startswith("asm-depth-run-agent::") or metadata.get(ASM_RUN_AGENT_METADATA_FLAG):
            count += 1
    return count


def asm_run_agent_status_from_events(events: Sequence[Any]) -> str:
    """The newest recorded status of *the* ASM run-agent task.

    A ladder that stops is only meaningful if the reading can say who stopped it:
    r21's run-agent was released ``completed`` after two claims and the view still
    said ``in_progress`` with three gates ``pending`` and no reason, which reads
    exactly like "still working".
    """

    status = ""
    for event in events:
        if str(getattr(event, "event_type", "")) not in {
            "agent_runtime.task_created",
            "agent_runtime.task_updated",
            "agent_runtime.task_released",
        }:
            continue
        payload = _event_payload(event)
        task = payload.get("task") if isinstance(payload.get("task"), dict) else {}
        update = payload.get("update") if isinstance(payload.get("update"), dict) else {}
        task_id = str(task.get("task_id") or payload.get("task_id") or "")
        metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
        if not metadata:
            metadata = update.get("metadata") if isinstance(update.get("metadata"), dict) else {}
        if not (task_id.startswith("asm-depth-run-agent::") or metadata.get(ASM_RUN_AGENT_METADATA_FLAG)):
            continue
        recorded = str(task.get("status") or payload.get("status") or update.get("status") or "")
        if recorded:
            status = recorded
    return status


def _relation_ownership_evidence(events: Sequence[Any]) -> dict[str, tuple[str, ...]]:
    """asset_id -> ownership evidence refs, from recorded passive relations."""

    wanted = {"resolves_to", "cname_to", "certificate_names", "observed_on", "same_service_identity"}
    by_asset: dict[str, list[str]] = {}
    for event in events:
        if str(getattr(event, "event_type", "")) != "passive_discovery.completed":
            continue
        payload = _event_payload(event)
        relations = payload.get("relations")
        if not isinstance(relations, (list, tuple)):
            continue
        for relation in relations:
            if not isinstance(relation, dict):
                continue
            if str(relation.get("relation_type") or "") not in wanted:
                continue
            from_asset = str(relation.get("from_asset_id") or "")
            for ref in relation.get("evidence_refs") or ():
                evidence_id = str(ref.get("evidence_id") if isinstance(ref, dict) else ref or "")
                if from_asset and evidence_id:
                    by_asset.setdefault(from_asset, []).append(evidence_id)
    return {asset_id: tuple(dict.fromkeys(refs)) for asset_id, refs in by_asset.items()}


#: Skip-reason codes by gate, used when a historically recorded gate record
#: predates the codes (older runs stored prose only).
_GATE_SKIP_CODE_BY_GATE = {
    "ownership_boundary": "no_ownership_evidence",
    "exposure_modeling": "no_version_artifact",
    "hypothesis_authoring": "no_hypothesis",
}


def _gate_reason_code(gate: str, status: str, recorded: str) -> str:
    code = str(recorded or "").strip()
    if code:
        return code
    if status == "pending":
        return "not_reached"
    if status == "skipped":
        return _GATE_SKIP_CODE_BY_GATE.get(gate, "")
    return ""


def build_asm_depth_view(
    *,
    engagement_id: str,
    events: Sequence[Any],
    assets: Sequence[Any] = (),
    assessment: Any = None,
    cve_candidates: Sequence[Any] = (),
    plan: ReconPlan | None = None,
) -> dict[str, Any]:
    """Assemble the Stage 1 depth read model the asset page renders.

    Everything here is derived from recorded artefacts (events, the web
    assessment, CVE candidates) so the panel can never show a claim the run did
    not make: a gate with neither evidence nor a reason stays ``pending``.
    """

    metadata = _asm_run_agent_metadata_from_events(events)
    advance = _asm_advance_payload_from_events(events)
    raw_plan = advance.get("recon_plan") or metadata.get("recon_plan") or {}
    effective_plan = plan
    if effective_plan is None and isinstance(raw_plan, dict) and raw_plan:
        try:
            effective_plan = ReconPlan.model_validate(raw_plan)
        except ValueError:
            effective_plan = None
    state = None
    if isinstance(advance.get("state"), dict):
        try:
            state = AsmDepthState.model_validate(advance["state"])
        except ValueError:
            state = None
    if state is None:
        state = asm_depth_state_from_task_metadata(metadata, engagement_id=engagement_id, plan=effective_plan)

    lane_routing = advance.get("lane_routing") if isinstance(advance.get("lane_routing"), dict) else {}
    if not lane_routing and state is not None:
        lane_routing = _lane_routing_from_state(state)

    ownership_evidence = _relation_ownership_evidence(events)
    required_lanes = {
        str(lane)
        for lane in (
            effective_plan.lanes_required
            if effective_plan is not None
            else (state.lanes_required if state is not None else ())
        )
    }
    ownership_applies = bool(
        required_lanes & {"domain", "org_asn", "cloud_cdn"}
    )
    ownership = []
    for asset in assets:
        asset_id = str(getattr(asset, "asset_id", "") or "")
        refs = ownership_evidence.get(asset_id, ())
        evidenced = ownership_applies and bool(refs)
        ownership.append(
            {
                "asset_id": asset_id,
                "value": str(getattr(asset, "value", "") or ""),
                "asset_type": str(getattr(asset, "asset_type", "") or ""),
                "status": (
                    "not_applicable"
                    if not ownership_applies
                    else "evidenced"
                    if evidenced
                    else "unproven"
                ),
                "criteria": (
                    "direct URL/IP targets are covered by authorization and do not require a DNS/ASN ownership relation"
                    if not ownership_applies
                    else "DNS/CNAME/certificate relation carries an evidence reference"
                    if evidenced
                    else "no DNS/ownership/certificate relation in this run carried an evidence reference"
                ),
                "criteria_code": (
                    "ownership_not_applicable"
                    if not ownership_applies
                    else "ownership_evidenced"
                    if evidenced
                    else "ownership_unproven"
                ),
                "evidence_refs": list(refs),
            }
        )

    exposure: list[dict[str, Any]] = []
    for candidate in cve_candidates:
        exposure.append(
            {
                "component": str(getattr(candidate, "component", "") or ""),
                "version": str(getattr(candidate, "version", "") or ""),
                "cve_id": str(getattr(candidate, "cve_id", "") or ""),
                "severity": str(getattr(candidate, "severity", "") or ""),
                "confidence": str(getattr(candidate, "confidence", "") or ""),
                "summary": str(getattr(candidate, "summary", "") or ""),
                "evidence_refs": [
                    str(item)
                    for item in (
                        [getattr(candidate, "matched_fingerprint", "")] if getattr(candidate, "matched_fingerprint", "") else []
                    )
                ],
            }
        )
    surface = getattr(assessment, "web_surface", None) if assessment is not None else None
    technologies = list(getattr(surface, "technologies", ()) or ()) if surface is not None else []
    surface_urls = list(getattr(surface, "urls", ()) or ()) if surface is not None else []
    fallback_binding = str(surface_urls[0]) if surface_urls else ""
    observed_versions = [
        item
        for item in technologies
        if isinstance(item, str) and any(char.isdigit() for char in item)
    ]
    # A technology whose version the target never disclosed cannot be matched
    # against known vulnerabilities.  Reporting that explicitly stops a reader
    # from assuming "component listed -> vulnerabilities listed".
    unversioned_technologies = [
        item
        for item in technologies
        if isinstance(item, str) and item.strip() and not any(char.isdigit() for char in item)
    ]

    findings = tuple(getattr(assessment, "candidate_findings", ()) or ()) if assessment is not None else ()
    if state is not None and state.hypotheses:
        # The run's own hypotheses stay authoritative for the claim, criteria
        # and probes; only an unreadable internal binding is repaired, using the
        # observed site URL recorded by the same run.
        findings_by_id = {
            str(getattr(finding, "finding_id", "") or ""): finding for finding in findings
        }
        hypotheses = []
        for item in state.hypotheses:
            entry = dict(item)
            entry["target_binding"] = _presentable_binding(
                str(entry.get("target_binding") or ""), fallback_binding
            )
            # Runs recorded before the display codes existed carry plain English
            # prose.  Recover the codes from the finding they were derived from so
            # the UI can localize them instead of showing backend wording.
            provenance = entry.get("provenance") if isinstance(entry.get("provenance"), dict) else {}
            source_finding = findings_by_id.get(str(provenance.get("source_finding_id") or ""))
            if not entry.get("claim_code"):
                entry["claim_code"] = str(getattr(source_finding, "category", "") or "")
            if not entry.get("claim_detail"):
                raw_claim = str(entry.get("claim") or "")
                entry["claim_detail"] = raw_claim.split(":", 1)[1].strip() if ":" in raw_claim else ""
            if not entry.get("criteria_code"):
                plan = getattr(source_finding, "validation_plan", None)
                channel = str((plan or {}).get("channel_type") or "") if isinstance(plan, dict) else ""
                entry["criteria_code"] = channel or "bounded_probe"
            hypotheses.append(entry)
    else:
        hypotheses = hypotheses_from_findings(findings, fallback_binding=fallback_binding)

    recorded = {record.gate: record for record in (state.gates if state is not None else ())}
    # a rung the run never walked is a fact about the *run*, not a decision
    # about the rung -- so it is presented (with the reason) and never written as
    # a "skipped" record, which would claim we looked and it did not apply.  r21
    # and r11 both ended with all three gates "not reached yet", which reads as
    # "still coming" for a run that is over.
    run_agent_status = asm_run_agent_status_from_events(events)
    gates_stopped = bool(
        state is not None
        and not state.complete
        and run_agent_status in _RUN_AGENT_STOPPED_STATUSES
    )
    gates = []
    for gate in ASM_DEPTH_GATES:
        record = recorded.get(gate)
        if record is None:
            if gates_stopped:
                gates.append(
                    {
                        "gate": gate,
                        "status": "skipped",
                        "evidence_refs": [],
                        # The console owns the wording (`reasonLabel(reason_code)`); the payload
                        # carries the code and the fact it needs.  A platform sentence here was
                        # a second source for one fact -- and an English one, on a Chinese
                        # screen.
                        "reason_code": "run_ended_before_rung",
                        "detail": {
                            "derived_by": "asm_depth_view",
                            "run_agent_status": run_agent_status,
                        },
                    }
                )
            else:
                gates.append(
                    {
                        "gate": gate,
                        "status": "pending",
                        "evidence_refs": [],
                        "reason_code": "not_reached",
                        "detail": {},
                    }
                )
            continue
        gates.append(
            {
                "gate": gate,
                "status": record.status,
                "evidence_refs": list(record.evidence_refs),
                "reason": record.reason,
                "reason_code": _gate_reason_code(gate, record.status, record.reason_code),
                "detail": dict(record.detail),
            }
        )

    warnings: list[str] = []
    if state is None:
        warnings.append("no ASM depth run-agent has been materialized for this engagement yet")
    elif effective_plan is None:
        warnings.append("recon_plan is not recorded; re-run the graph to materialize it")

    # a stopped ladder has to say who stopped it.  Without this, a finished
    # run renders as "in_progress" with every gate "not reached yet", which is
    # indistinguishable from work in flight.
    stall: dict[str, Any] = {}
    if state is not None and not state.complete:
        if run_agent_status in _RUN_AGENT_STOPPED_STATUSES:
            stall = {
                "reason_code": "run_agent_stopped_before_the_gates",
                "node": state.node,
                "run_agent_status": run_agent_status,
                "claims_since_last_advance": int(advance.get("claims_since_last_advance") or 0),
                "needs": (
                    "another ASM run-agent claim (a new lease) or an explicit operator "
                    "decision to close the ladder"
                ),
            }
            warnings.append(
                f"ASM depth is stalled at {state.node}: the run-agent was released "
                f"{run_agent_status} and no further claim advanced the ladder"
            )

    return {
        "schema_version": "netsec.asm_depth_view/1",
        "engagement_id": engagement_id,
        # how many times the platform had to open another claiming
        # opportunity (generations beyond the first).  A ladder that needed
        # redispatches is a fact the panel and the run reading must show, not
        # something to infer from task history.
        "redispatch_count": max(0, asm_run_agent_generation_count(events) - 1),
        "node": state.node if state is not None else "",
        "complete": bool(state.complete) if state is not None else False,
        "depth_status": (state.depth_status if state is not None else "pending"),
        "gates_without_evidence": list(state.gates_without_evidence) if state is not None else [],
        # Endpoint-level coverage: what the crawl found vs what a tool actually
        # requested.  Without it the panel can show "Web surface: 35 paths" and
        # still hide that 12 of them were never touched.
        "endpoint_coverage": build_endpoint_coverage(assessment, events),
        "intensity": effective_plan.intensity if effective_plan else "",
        "floor_intensity": effective_plan.floor_intensity if effective_plan else "",
        "rationale": effective_plan.rationale if effective_plan else "",
        "max_run_agents": effective_plan.max_run_agents if effective_plan else 0,
        "lanes_required": list(effective_plan.lanes_required) if effective_plan else [],
        "lanes_completed": list(state.lanes_completed) if state is not None else [],
        "channels_required": list(effective_plan.channels_required) if effective_plan else [],
        "channels_skipped": (
            [
                {"channel": item.channel, "reason": item.reason, "reason_code": item.reason_code}
                for item in effective_plan.channels_skipped
            ]
            if effective_plan
            else []
        ),
        "gates": gates,
        "lanes": [
            {"lane": lane, "asset_ids": list(ids)}
            for lane, ids in (lane_routing.get("assignments") or {}).items()
        ],
        "no_response_asset_ids": list(lane_routing.get("no_response_asset_ids") or ()),
        "ownership": ownership,
        "exposure_versions": observed_versions,
        "unversioned_technologies": unversioned_technologies,
        "exposure": exposure,
        "hypotheses": [dict(item) for item in hypotheses],
        "warnings": warnings,
        "stall": stall,
    }


def _lane_routing_from_state(state: AsmDepthState) -> dict[str, Any]:
    """Lane view for a state whose run-agent has not recorded routing yet."""

    return {"assignments": {}, "no_response_asset_ids": list(state.no_response_asset_ids), "criteria": {}}


class GateRecord(BaseModel):
    """Result of one depth gate: evidence, or an explicit skip with a reason."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    gate: str = Field(min_length=1)
    status: Literal["evidence", "skipped"]
    evidence_refs: tuple[str, ...] = ()
    reason: str = ""
    # Stable machine code for the skip cause, so a UI can localize the reason
    # while the audit keeps the exact text the run recorded.
    reason_code: str = ""
    detail: dict[str, Any] = Field(default_factory=dict)


class AsmDepthState(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str = ""
    intensity: ReconIntensity = "direct"
    lanes_required: tuple[str, ...] = ()
    lanes_completed: tuple[str, ...] = ()
    node: str = ASM_STAGE_NODES[0]
    gates: tuple[GateRecord, ...] = ()
    no_response_asset_ids: tuple[str, ...] = ()
    hypotheses: tuple[dict[str, Any], ...] = ()
    blockers: tuple[str, ...] = ()
    next_action: str = ""
    complete: bool = False
    # "Complete" must mean the depth assessment actually produced evidence, not
    # merely that the state machine reached its last node.  Recorded on a real
    # run: the machine reported complete=True while a gate had only a skip and
    # the underlying web_surface task was blocked.
    gates_without_evidence: tuple[str, ...] = ()
    depth_status: str = "pending"

    def gate(self, name: str) -> GateRecord | None:
        for record in self.gates:
            if record.gate == name:
                return record
        return None


def _next_node(current: str) -> str:
    try:
        index = ASM_STAGE_NODES.index(current)
    except ValueError:
        return ASM_STAGE_NODES[0]
    if index + 1 >= len(ASM_STAGE_NODES):
        return ASM_STAGE_NODES[-1]
    return ASM_STAGE_NODES[index + 1]


def _node_applies(node: str, lanes_required: set[str]) -> tuple[bool, str]:
    """Whether a ladder rung is a question this scope can answer.

    ``ownership_boundary`` asks who owns the target -- a domain/ASN/certificate
    question, meaningless for a single URL or IP.  ``exposure_modeling`` asks
    what is exposed -- it needs a web or service lane to have run.  Everything
    else (and the final rung) always applies.
    """

    if node == "ownership_boundary":
        if lanes_required & {"domain", "org_asn", "cloud_cdn"}:
            return True, ""
        return False, "ownership is a domain/ASN question and no such lane is required for this scope"
    if node == "exposure_modeling":
        if lanes_required & {"web", "service_port"}:
            return True, ""
        return False, "exposure modelling needs a web or service lane and neither is required here"
    return True, ""


def advance_asm_depth(
    state: AsmDepthState,
    *,
    lane_results: dict[str, Any] | None = None,
    ownership_evidence: Sequence[str] = (),
    ownership_skip_reason: str = "",
    version_evidence: Sequence[str] = (),
    version_skip_reason: str = "",
    hypotheses: Sequence[dict[str, Any]] = (),
    hypothesis_skip_reason: str = "",
) -> AsmDepthState:
    """Advance the ASM state machine by one node and record the gate decision.

    Gates follow the same discipline as the capability probe: a gate either
    carries evidence or records an explicit ``skipped`` status with a reason.
    Calling a gate with neither is a programming error, not a silent pass.
    """

    node = state.node
    updates: dict[str, Any] = {}
    gates = list(state.gates)

    if node == "lane_execution":
        completed = set(state.lanes_completed)
        completed.update(str(lane) for lane in (lane_results or {}).keys())
        updates["lanes_completed"] = tuple(lane for lane in ASM_LANES if lane in completed)
    elif node == "ownership_boundary":
        gates.append(
            _gate_record(
                gate="ownership_boundary",
                evidence=ownership_evidence,
                skip_reason=ownership_skip_reason or "ownership could not be established from available evidence",
                skip_reason_code="no_ownership_evidence",
                detail={"criteria": "ASN/WHOIS/RDAP/certificate evidence refs"},
            )
        )
    elif node == "exposure_modeling":
        gates.append(
            _gate_record(
                gate="exposure_modeling",
                evidence=version_evidence,
                skip_reason=version_skip_reason or "no fingerprint produced a version assertion",
                skip_reason_code="no_version_artifact",
                detail={"criteria": "version assertion must carry an artifact evidence ref"},
            )
        )
    elif node == "hypothesis_authoring":
        gates.append(
            _gate_record(
                gate="hypothesis_authoring",
                evidence=[str(item.get("target_binding") or index) for index, item in enumerate(hypotheses)],
                skip_reason=hypothesis_skip_reason or "no testable hypothesis survived the exposure model",
                skip_reason_code="no_hypothesis",
                detail={
                    "criteria": "each hypothesis binds a target and declares falsification criteria",
                    "origin": "asm",
                },
            )
        )
        tagged: list[dict[str, Any]] = []
        for item in hypotheses:
            entry = dict(item)
            entry["origin"] = "asm"
            # ASM never claims a confirmed finding; the ceiling travels with the
            # hypothesis so Host knows what is still unproven.
            entry.setdefault("evidence_level_cap", ASM_EVIDENCE_LEVEL_CEILING)
            tagged.append(entry)
        updates["hypotheses"] = tuple(tagged)

    # The ladder is a skeleton, and which rungs it actually walks follows the
    # scope shape the plan derived (design review 03 §4.0/§4.5: the non-linearity
    # lives in the lanes and the coverage queue, the ladder only keeps the
    # skeleton).  A single-URL engagement has no domain or org lane, so an
    # "ownership boundary" gate is not a step it can take -- walking it anyway
    # made every shape traverse the same six rungs and record a meaningless skip.
    # A rung that does not apply is closed with an explicit reason instead of
    # being walked, so the "evidence or explicit skip" discipline still holds.
    next_node = _next_node(node)
    lanes_required = {str(lane) for lane in (state.lanes_required or ())}
    # Only a *derived* plan can say which rungs do not apply: an empty lane set
    # means "the plan has not been computed for this state", not "no lane is
    # required", and guessing there would silently drop gates.
    while lanes_required and next_node and next_node not in {ASM_STAGE_NODES[-1], node}:
        applicable, reason = _node_applies(next_node, lanes_required)
        if applicable:
            break
        if next_node in ASM_DEPTH_GATES and state.gate(next_node) is None:
            gates.append(
                GateRecord(
                    gate=next_node,
                    status="skipped",
                    reason=reason,
                    reason_code="lane_not_required",
                    detail={"lanes_required": sorted(lanes_required)},
                )
            )
        next_node = _next_node(next_node)
    updates["node"] = next_node
    reached_last_node = node == ASM_STAGE_NODES[-1]
    gates_without_evidence = tuple(record.gate for record in gates if record.status != "evidence")
    updates["gates_without_evidence"] = gates_without_evidence
    updates["complete"] = reached_last_node and not gates_without_evidence
    updates["depth_status"] = (
        "complete" if updates["complete"] else "partial" if reached_last_node else "in_progress"
    )
    updates["gates"] = tuple(gates)
    updates["next_action"] = next_node
    return state.model_copy(update=updates)


def _gate_record(
    *,
    gate: str,
    evidence: Sequence[str],
    skip_reason: str,
    skip_reason_code: str = "",
    detail: dict[str, Any],
) -> GateRecord:
    refs = tuple(str(item) for item in evidence if str(item).strip())
    if refs:
        return GateRecord(gate=gate, status="evidence", evidence_refs=refs, detail=detail)
    return GateRecord(
        gate=gate,
        status="skipped",
        reason=skip_reason,
        reason_code=skip_reason_code,
        detail=detail,
    )


def unresolved_gates(state: AsmDepthState) -> tuple[str, ...]:
    """Gates that violate "evidence, or an explicit skip with a reason".

    A gate is unresolved when the machine has already moved past it without
    leaving a record, or when it was skipped without stating why.  A silent skip
    is a contract violation, not a quiet pass.
    """

    def _index(node: str) -> int:
        try:
            return ASM_STAGE_NODES.index(node)
        except ValueError:
            return len(ASM_STAGE_NODES)

    current = _index(state.node)
    problems: list[str] = []
    for gate in ASM_DEPTH_GATES:
        record = state.gate(gate)
        if record is None:
            if state.complete or current > _index(gate):
                problems.append(gate)
            continue
        if record.status == "skipped" and not record.reason.strip():
            problems.append(gate)
    return tuple(problems)
