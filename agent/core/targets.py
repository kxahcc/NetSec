from __future__ import annotations

from dataclasses import asdict
from ipaddress import ip_address, ip_network
from pathlib import Path

from agent.core.config import load_yaml
from agent.core.models import Scope
from agent.core.run_state import TargetCandidate


INFRASTRUCTURE_HINTS = {
    "gateway",
    "dhcp",
    "attacker",
    "host",
    "vmnet",
}


def target_from_manifest(path: str | Path) -> str:
    raw = load_yaml(path)
    target = raw.get("target", {})
    interface = target.get("interface", {})
    ip = interface.get("ipv4") or target.get("ip")
    if not ip:
        raise ValueError(f"Manifest has no target.interface.ipv4: {path}")
    return str(ip)


def scope_for_direct_target(base: Scope, target: str) -> Scope:
    allowed = tuple(dict.fromkeys((*base.allowed_hosts, target)))
    return Scope(
        allowed_hosts=allowed,
        denied_hosts=base.denied_hosts,
        allow_subnet_targets=base.allow_subnet_targets,
        max_hosts_per_run=base.max_hosts_per_run,
    )


def scope_for_authorized_cidr(base: Scope, cidr: str) -> Scope:
    ip_network(cidr, strict=False)
    allowed = tuple(dict.fromkeys((*base.allowed_hosts, cidr)))
    return Scope(
        allowed_hosts=allowed,
        denied_hosts=base.denied_hosts,
        allow_subnet_targets=True,
        max_hosts_per_run=base.max_hosts_per_run,
    )


def score_candidates(candidates: list[TargetCandidate], denied_hosts: tuple[str, ...] = ()) -> list[TargetCandidate]:
    scored: list[TargetCandidate] = []
    for candidate in candidates:
        if candidate.host in denied_hosts:
            continue
        score = candidate.score
        reasons = list(candidate.reasons)
        for port in candidate.open_ports:
            if port in {80, 443, 8080, 8443}:
                score += 15
                reasons.append(f"common web port {port}")
            elif port in {445, 3389, 5985}:
                score += 12
                reasons.append(f"windows management port {port}")
        services_text = " ".join(candidate.services).lower()
        if any(token in services_text for token in ("http", "https", "www", "web")):
            score += 12
            reasons.append("HTTP-like service")
        if "microsoft-ds" in services_text or "smb" in services_text:
            score += 10
            reasons.append("SMB-like service")
        if "ms-wbt-server" in services_text or "rdp" in services_text:
            score += 8
            reasons.append("RDP-like service")
        if _looks_like_infra(candidate):
            score -= 50
            reasons.append("Infrastructure-like address")
        candidate.score = score
        candidate.reasons = sorted(set(reasons))
        scored.append(candidate)
    return sorted(scored, key=lambda item: item.score, reverse=True)


def select_target(candidates: list[TargetCandidate], requested: str | None = None, require_confirmation: bool = True) -> str:
    if requested:
        return requested
    if not candidates:
        raise ValueError("No target candidates available for selection.")
    if require_confirmation and len(candidates) > 1:
        raise ValueError("Multiple target candidates found; provide --selected-target to confirm one.")
    return candidates[0].host


def candidate_dicts(candidates: list[TargetCandidate]) -> list[dict[str, object]]:
    return [asdict(candidate) for candidate in candidates]


def candidate_rows(candidates: list[TargetCandidate]) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for index, candidate in enumerate(candidates, start=1):
        rows.append(
            {
                "index": index,
                "host": candidate.host,
                "hostname": candidate.hostname or "",
                "score": candidate.score,
                "open_ports": list(candidate.open_ports),
                "services": list(candidate.services),
                "confirmed": candidate.confirmed,
                "reasons": list(candidate.reasons),
            }
        )
    return rows


def format_candidate_table(candidates: list[TargetCandidate]) -> str:
    rows = candidate_rows(candidates)
    if not rows:
        return "No target candidates found.\n"
    lines = [
        "Target Candidates",
        "=================",
        "Idx  Host             Score  Ports                 Services",
        "---  ---------------  -----  --------------------  --------------------",
    ]
    for row in rows:
        ports = ",".join(str(port) for port in row["open_ports"]) or "-"
        services = ",".join(str(service) for service in row["services"]) or "-"
        lines.append(f"{row['index']:>3}  {row['host']:<15}  {row['score']:>5}  {ports:<20}  {services:<20}")
        reasons = row["reasons"]
        if reasons:
            lines.append(f"     reasons: {'; '.join(str(reason) for reason in reasons[:5])}")
    return "\n".join(lines) + "\n"


def validate_host_in_scope(host: str, scope: Scope) -> None:
    if host in scope.denied_hosts:
        raise ValueError(f"Selected target {host} is explicitly denied.")
    normalized_host = str(host or "").strip().lower().rstrip(".")
    for allowed in scope.allowed_hosts:
        normalized_allowed = str(allowed).strip().lower().rstrip(".")
        if not normalized_allowed:
            continue
        if normalized_host == normalized_allowed:
            return
        # Root-domain scope covers its subdomains (www.example.com within
        # example.com), matching PolicyEngine._is_allowed_host.
        if "." in normalized_allowed and normalized_host.endswith("." + normalized_allowed):
            return
        if scope.allow_subnet_targets and "/" in normalized_allowed:
            if ip_address(normalized_host) in ip_network(normalized_allowed, strict=False):
                return
    raise ValueError(f"Selected target {host} is outside allowed scope {scope.allowed_hosts}.")


def _looks_like_infra(candidate: TargetCandidate) -> bool:
    text = f"{candidate.hostname or ''} {' '.join(candidate.reasons)} {' '.join(candidate.services)}".lower()
    return any(hint in text for hint in INFRASTRUCTURE_HINTS)
