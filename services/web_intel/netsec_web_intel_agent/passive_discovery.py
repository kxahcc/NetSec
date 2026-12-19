from __future__ import annotations

import ipaddress
import json
import hashlib
import re
from collections.abc import Iterable, Sequence
from typing import Protocol

from pydantic import BaseModel, ConfigDict, Field

from netsec_v2_contracts import AssetRelation, AssetType, RelationType, ScopePolicySnapshot

from .domains import is_subdomain, registrable_domain
from .normalization import DiscoveredAsset, asset_id_for, normalize_asset_value

_DIG_ANSWER_LINE = re.compile(
    r"^(\S+)\s+(?:\d+\s+)?IN\s+(A|AAAA|CNAME|NS|MX|TXT)\s+(.+)$",
    re.IGNORECASE,
)


class PassiveDiscoverySeed(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    scope_snapshot_id: str = Field(min_length=1)
    root_domains: tuple[str, ...] = Field(default_factory=tuple)
    discovery_root_domains: tuple[str, ...] = Field(default_factory=tuple)
    cidrs: tuple[str, ...] = Field(default_factory=tuple)
    asns: tuple[str, ...] = Field(default_factory=tuple)


class PassiveDiscoveryProfile(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    connector_names: tuple[str, ...] = Field(default_factory=tuple)
    dry_run: bool = True
    include_scope_seeds: bool = True
    include_dns_resolution: bool = True
    dns_resolution_limit: int | None = Field(default=300, ge=0)
    max_candidates: int | None = Field(default=None, ge=0)


class PassiveDiscoveryCommand(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    connector_name: str = Field(min_length=1)
    argv: tuple[str, ...] = Field(min_length=1)
    env_keys: tuple[str, ...] = Field(default_factory=tuple)
    passive_only: bool = True


class PassiveDiscoveryCommandResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    command: PassiveDiscoveryCommand
    exit_code: int
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    failure_class: str = ""
    repair_hint: str = ""


class PassiveDiscoveryConnectorResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    connector_name: str = Field(min_length=1)
    discoveries: tuple[DiscoveredAsset, ...] = Field(default_factory=tuple)
    relations: tuple[AssetRelation, ...] = Field(default_factory=tuple)
    planned_commands: tuple[PassiveDiscoveryCommand, ...] = Field(default_factory=tuple)
    warnings: tuple[str, ...] = Field(default_factory=tuple)


class PassiveDiscoveryRunResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    seed: PassiveDiscoverySeed
    discoveries: tuple[DiscoveredAsset, ...] = Field(default_factory=tuple)
    relations: tuple[AssetRelation, ...] = Field(default_factory=tuple)
    connector_results: tuple[PassiveDiscoveryConnectorResult, ...] = Field(default_factory=tuple)
    planned_commands: tuple[PassiveDiscoveryCommand, ...] = Field(default_factory=tuple)
    warnings: tuple[str, ...] = Field(default_factory=tuple)
    truncated: bool = False


class PassiveCommandRunner(Protocol):
    def run(self, command: PassiveDiscoveryCommand) -> PassiveDiscoveryCommandResult: ...


class PassiveDiscoveryConnector(Protocol):
    name: str

    def collect(
        self,
        seed: PassiveDiscoverySeed,
        *,
        profile: PassiveDiscoveryProfile,
        runner: PassiveCommandRunner | None = None,
    ) -> PassiveDiscoveryConnectorResult: ...


class ScopeSeedConnector:
    name = "scope_seed"

    def collect(
        self,
        seed: PassiveDiscoverySeed,
        *,
        profile: PassiveDiscoveryProfile,
        runner: PassiveCommandRunner | None = None,
    ) -> PassiveDiscoveryConnectorResult:
        if not profile.include_scope_seeds:
            return PassiveDiscoveryConnectorResult(connector_name=self.name)
        discoveries: list[DiscoveredAsset] = []
        relations: list[AssetRelation] = []
        source_id = f"scope:{seed.scope_snapshot_id}"
        for domain in seed.root_domains:
            # A scope seed that is an IP literal is not a domain asset; typing it
            # as ROOT_DOMAIN/SUBDOMAIN would publish a fake node in the asset
            # graph.  Such seeds already belong to the CIDR/IP scope lane.
            try:
                ipaddress.ip_address(str(domain).split("/", 1)[0])
                continue
            except ValueError:
                pass
            asset_type = AssetType.SUBDOMAIN if is_subdomain(domain) else AssetType.ROOT_DOMAIN
            discoveries.append(
                DiscoveredAsset(
                    asset_type=asset_type,
                    value=domain,
                    source_id=source_id,
                    source_type=self.name,
                )
            )
            if asset_type is AssetType.SUBDOMAIN:
                parent = registrable_domain(domain)
                if parent != domain:
                    relations.append(
                        _passive_relation(
                            asset_id_for(AssetType.SUBDOMAIN, domain),
                            RelationType.BELONGS_TO_DOMAIN,
                            asset_id_for(AssetType.ROOT_DOMAIN, parent),
                            confidence=0.95,
                        )
                    )
        for cidr in seed.cidrs:
            discoveries.append(
                DiscoveredAsset(
                    asset_type=AssetType.CIDR,
                    value=cidr,
                    source_id=source_id,
                    source_type=self.name,
                )
            )
        for asn in seed.asns:
            discoveries.append(
                DiscoveredAsset(
                    asset_type=AssetType.ASN,
                    value=asn,
                    source_id=source_id,
                    source_type=self.name,
                )
            )
        return PassiveDiscoveryConnectorResult(
            connector_name=self.name,
            discoveries=tuple(discoveries),
            relations=tuple(_deduplicate_relations(relations)),
        )


class StaticDiscoveryConnector:
    def __init__(
        self,
        discoveries: Sequence[DiscoveredAsset],
        *,
        name: str = "static_fixture",
        relations: Sequence[AssetRelation] = (),
    ) -> None:
        self.name = name
        self._discoveries = tuple(discoveries)
        self._relations = tuple(relations)

    def collect(
        self,
        seed: PassiveDiscoverySeed,
        *,
        profile: PassiveDiscoveryProfile,
        runner: PassiveCommandRunner | None = None,
    ) -> PassiveDiscoveryConnectorResult:
        return PassiveDiscoveryConnectorResult(
            connector_name=self.name,
            discoveries=self._discoveries,
            relations=self._relations,
        )


class SubfinderConnector:
    name = "subfinder"

    def collect(
        self,
        seed: PassiveDiscoverySeed,
        *,
        profile: PassiveDiscoveryProfile,
        runner: PassiveCommandRunner | None = None,
    ) -> PassiveDiscoveryConnectorResult:
        discovery_domains = seed.discovery_root_domains or seed.root_domains
        commands = tuple(_subfinder_command(domain) for domain in discovery_domains)
        if profile.dry_run:
            return PassiveDiscoveryConnectorResult(connector_name=self.name, planned_commands=commands)
        if runner is None:
            return PassiveDiscoveryConnectorResult(
                connector_name=self.name,
                planned_commands=commands,
                warnings=("subfinder runner is required when dry_run is false",),
            )
        discoveries: list[DiscoveredAsset] = []
        warnings: list[str] = []
        for command in commands:
            result = runner.run(command)
            if result.exit_code != 0:
                warnings.append(
                    _failure_warning(
                        "subfinder",
                        _domain_from_command(command),
                        result,
                    )
                )
                continue
            parsed = parse_subfinder_jsonl(result.stdout, source_uri=" ".join(command.argv))
            discoveries.extend(parsed.discoveries)
            warnings.extend(parsed.warnings)
        return PassiveDiscoveryConnectorResult(
            connector_name=self.name,
            discoveries=tuple(discoveries),
            planned_commands=commands,
            warnings=tuple(warnings),
        )


class AmassPassiveConnector:
    name = "amass_passive"

    def collect(
        self,
        seed: PassiveDiscoverySeed,
        *,
        profile: PassiveDiscoveryProfile,
        runner: PassiveCommandRunner | None = None,
    ) -> PassiveDiscoveryConnectorResult:
        discovery_domains = seed.discovery_root_domains or seed.root_domains
        commands = tuple(_amass_passive_command(domain) for domain in discovery_domains)
        if profile.dry_run:
            return PassiveDiscoveryConnectorResult(connector_name=self.name, planned_commands=commands)
        if runner is None:
            return PassiveDiscoveryConnectorResult(
                connector_name=self.name,
                planned_commands=commands,
                warnings=("amass runner is required when dry_run is false",),
            )
        discoveries: list[DiscoveredAsset] = []
        warnings: list[str] = []
        for command in commands:
            result = runner.run(command)
            if result.exit_code != 0:
                warnings.append(
                    _failure_warning(
                        "amass",
                        _domain_from_command(command),
                        result,
                    )
                )
                continue
            parsed = parse_amass_jsonl(result.stdout, source_uri=" ".join(command.argv))
            discoveries.extend(parsed.discoveries)
            warnings.extend(parsed.warnings)
        return PassiveDiscoveryConnectorResult(
            connector_name=self.name,
            discoveries=tuple(discoveries),
            planned_commands=commands,
            warnings=tuple(warnings),
        )


class PassiveDiscoveryWorker:
    def __init__(
        self,
        connectors: Sequence[PassiveDiscoveryConnector] | None = None,
        *,
        runner: PassiveCommandRunner | None = None,
    ) -> None:
        self.connectors = tuple(connectors or default_passive_connectors())
        self.runner = runner

    def run(
        self,
        scope_snapshot: ScopePolicySnapshot,
        *,
        profile: PassiveDiscoveryProfile | None = None,
    ) -> PassiveDiscoveryRunResult:
        active_profile = profile or PassiveDiscoveryProfile()
        seed = passive_seed_from_scope(scope_snapshot)
        selected_connectors = self._selected_connectors(active_profile.connector_names)
        connector_results = tuple(
            connector.collect(seed, profile=active_profile, runner=self.runner) for connector in selected_connectors
        )
        discovered = _deduplicate_discoveries(
            discovery for result in connector_results for discovery in result.discoveries
        )
        if active_profile.include_dns_resolution:
            hosts = [
                discovery.value
                for discovery in discovered
                if discovery.asset_type in {AssetType.SUBDOMAIN, AssetType.ROOT_DOMAIN}
            ]
            hosts.extend(seed.root_domains)
            dns_result = _dns_resolution_pass(
                hosts,
                profile=active_profile,
                runner=self.runner,
                scope_roots=seed.discovery_root_domains or seed.root_domains,
            )
            connector_results = (*connector_results, dns_result)
            discovered = _deduplicate_discoveries((*discovered, *dns_result.discoveries))
        all_discoveries = discovered
        max_candidates = (
            active_profile.max_candidates
            if active_profile.max_candidates is not None
            else scope_snapshot.quotas.passive_candidates
        )
        truncated = len(all_discoveries) > max_candidates
        discoveries = tuple(all_discoveries[:max_candidates])
        warnings = [warning for result in connector_results for warning in result.warnings]
        if truncated:
            warnings.append(f"passive candidate quota truncated {len(all_discoveries)} discoveries to {max_candidates}")
        discovered_asset_ids = {
            asset_id_for(discovery.asset_type, normalize_asset_value(discovery.asset_type, discovery.value))
            for discovery in discoveries
        }
        relations = _deduplicate_relations(
            relation
            for result in connector_results
            for relation in result.relations
            if relation.from_asset_id in discovered_asset_ids
        )
        return PassiveDiscoveryRunResult(
            seed=seed,
            discoveries=discoveries,
            relations=tuple(relations),
            connector_results=connector_results,
            planned_commands=tuple(command for result in connector_results for command in result.planned_commands),
            warnings=tuple(warnings),
            truncated=truncated,
        )

    def _selected_connectors(self, connector_names: tuple[str, ...]) -> tuple[PassiveDiscoveryConnector, ...]:
        if not connector_names:
            return self.connectors
        requested = set(connector_names)
        return tuple(connector for connector in self.connectors if connector.name in requested)


def default_passive_connectors() -> tuple[PassiveDiscoveryConnector, ...]:
    return (ScopeSeedConnector(), SubfinderConnector(), AmassPassiveConnector())


def passive_seed_from_scope(scope_snapshot: ScopePolicySnapshot) -> PassiveDiscoverySeed:
    domains: list[str] = []
    discovery_domains: list[str] = []
    cidrs: list[str] = []
    asns: list[str] = []
    for root in scope_snapshot.allowed_roots:
        if _looks_like_asn(root):
            asns.append(normalize_asset_value(AssetType.ASN, root))
            continue
        if _looks_like_cidr(root):
            cidrs.append(normalize_asset_value(AssetType.CIDR, root))
            continue
        normalized = normalize_asset_value(AssetType.ROOT_DOMAIN, root)
        domains.append(normalized)
        # When the operator scoped a specific host (e.g. www.nwafu.edu.cn),
        # passive enumeration still needs the registrable parent
        # (nwafu.edu.cn) as the discovery root.  The host itself remains a
        # scope seed so the asset graph keeps the exact operator entry point.
        discovery_domains.append(
            registrable_domain(normalized) if is_subdomain(normalized) else normalized
        )
    root_domains = tuple(sorted(set((*domains, *discovery_domains))))
    return PassiveDiscoverySeed(
        scope_snapshot_id=scope_snapshot.snapshot_id,
        root_domains=root_domains,
        discovery_root_domains=tuple(sorted(set(discovery_domains))),
        cidrs=tuple(sorted(set(cidrs))),
        asns=tuple(sorted(set(asns))),
    )


def parse_subfinder_jsonl(stdout: str, *, source_uri: str | None = None) -> PassiveDiscoveryConnectorResult:
    return _parse_jsonl_hosts(
        stdout,
        connector_name="subfinder",
        host_fields=("host", "domain"),
        source_uri=source_uri,
    )


def _looks_like_amass_unsupported_usage(text: str) -> bool:
    lowered = (text or "").lower()
    return any(
        marker in lowered
        for marker in (
            "usage: amass",
            "usage of amass",
            "subcommand provided but not defined",
            "flag provided but not defined: -json",
            "unknown flag: -json",
            "amass [assoc|engine|enum|subs|track|viz]",
        )
    )


def parse_amass_jsonl(stdout: str, *, source_uri: str | None = None) -> PassiveDiscoveryConnectorResult:
    # Amass v4/v5 removed -json and standalone JSONL export; their usage/flag
    # text would otherwise be mis-parsed as zero discoveries.  Detect it here
    # as a defensive fallback for exit-0 help output (the runner classifies
    # the common exit-2 flag error before parsing).
    if _looks_like_amass_unsupported_usage(stdout):
        return PassiveDiscoveryConnectorResult(
            connector_name="amass_passive",
            discoveries=(),
            warnings=(
                "amass v4/v5 removed the -json output flag and no longer export standalone "
                "JSONL results; install OWASP Amass v3.23.0 "
                "(go install github.com/owasp-amass/amass/v3/cmd/amass@v3.23.0) or rely on "
                "subfinder_passive as the primary passive source.",
            ),
        )
    return _parse_jsonl_hosts(
        stdout,
        connector_name="amass_passive",
        host_fields=("name", "host", "domain"),
        source_uri=source_uri,
    )


def _dns_dig_command(host: str) -> PassiveDiscoveryCommand:
    return PassiveDiscoveryCommand(
        connector_name="dns_resolver",
        argv=("dig", "+noall", "+answer", "+time=3", "+tries=1", host),
        env_keys=(),
        passive_only=True,
    )


def parse_dig_answer(
    stdout: str,
    *,
    owner_host: str,
    scope_roots: tuple[str, ...],
) -> PassiveDiscoveryConnectorResult:
    """Parse ``dig +noall +answer`` output into IP/subdomain assets and links.

    Only records owned by the queried host are consumed.  A/AAAA records
    become IP assets with RESOLVES_TO edges; CNAME targets that stay inside
    the discovery scope become subdomain assets (CNAME_TO), otherwise they are
    kept as external references so the graph still shows the delegation.
    """

    discoveries: list[DiscoveredAsset] = []
    relations: list[AssetRelation] = []
    warnings: list[str] = []
    try:
        normalized_host = normalize_asset_value(AssetType.SUBDOMAIN, owner_host)
    except ValueError:
        normalized_host = owner_host.strip().rstrip(".").lower()
    from_asset_id = asset_id_for(AssetType.SUBDOMAIN, normalized_host)
    records: list[tuple[str, str, str]] = []
    for raw_line in stdout.splitlines():
        match = _DIG_ANSWER_LINE.match(raw_line.strip())
        if match is None:
            continue
        owner = match.group(1).rstrip(".").lower()
        record_type = match.group(2).upper()
        value = match.group(3).strip().rstrip(".").lower()
        records.append((owner, record_type, value))
    # Follow CNAME chains: A/AAAA records owned by a chained target are also
    # answers for the queried host (e.g. www -> revproxy -> 61.150.47.62).
    chain_owners = {normalized_host}
    changed = True
    while changed:
        changed = False
        for owner, record_type, value in records:
            if record_type == "CNAME" and owner in chain_owners and value not in chain_owners:
                chain_owners.add(value)
                changed = True
    for owner, record_type, value in records:
        if owner not in chain_owners:
            continue
        if record_type in {"A", "AAAA"} and _looks_like_ip(value):
            try:
                ip_value = str(ipaddress.ip_address(value))
            except ValueError:
                continue
            ip_asset_id = asset_id_for(AssetType.IP, ip_value)
            discoveries.append(
                DiscoveredAsset(
                    asset_type=AssetType.IP,
                    value=ip_value,
                    source_id="dns_resolver",
                    source_type="dns_resolver",
                )
            )
            relations.append(
                _passive_relation(
                    from_asset_id,
                    RelationType.RESOLVES_TO,
                    ip_asset_id,
                    confidence=0.95,
                )
            )
        elif record_type == "CNAME":
            cname_target = _normalize_dns_name(value)
            if cname_target is None:
                continue
            if any(cname_target == root or cname_target.endswith(f".{root}") for root in scope_roots):
                discoveries.append(
                    DiscoveredAsset(
                        asset_type=AssetType.SUBDOMAIN,
                        value=cname_target,
                        source_id="dns_resolver",
                        source_type="dns_resolver",
                    )
                )
                relations.append(
                    _passive_relation(
                        from_asset_id,
                        RelationType.CNAME_TO,
                        asset_id_for(AssetType.SUBDOMAIN, cname_target),
                        confidence=0.9,
                    )
                )
            else:
                relations.append(
                    _passive_relation(
                        from_asset_id,
                        RelationType.CNAME_TO,
                        _external_node_id("cname", cname_target),
                        confidence=0.9,
                    )
                )
    return PassiveDiscoveryConnectorResult(
        connector_name="dns_resolver",
        discoveries=tuple(_deduplicate_discoveries(discoveries)),
        relations=tuple(_deduplicate_relations(relations)),
        warnings=tuple(warnings),
    )


def _dns_resolution_pass(
    hosts: Iterable[str],
    *,
    profile: PassiveDiscoveryProfile,
    runner: PassiveCommandRunner | None,
    scope_roots: tuple[str, ...],
) -> PassiveDiscoveryConnectorResult:
    unique_hosts = tuple(
        dict.fromkeys(host.strip().rstrip(".").lower() for host in hosts if host and host.strip())
    )
    if profile.dns_resolution_limit is not None:
        unique_hosts = unique_hosts[: profile.dns_resolution_limit]
    commands = tuple(_dns_dig_command(host) for host in unique_hosts)
    if profile.dry_run:
        return PassiveDiscoveryConnectorResult(connector_name="dns_resolver", planned_commands=commands)
    if runner is None:
        return PassiveDiscoveryConnectorResult(
            connector_name="dns_resolver",
            planned_commands=commands,
            warnings=("dns resolver runner is required when dry_run is false",),
        )
    discoveries: list[DiscoveredAsset] = []
    relations: list[AssetRelation] = []
    warnings: list[str] = []
    for host, command in zip(unique_hosts, commands):
        result = runner.run(command)
        if result.exit_code != 0:
            warnings.append(_failure_warning("dns_resolver", host, result))
            continue
        parsed = parse_dig_answer(result.stdout, owner_host=host, scope_roots=scope_roots)
        discoveries.extend(parsed.discoveries)
        relations.extend(parsed.relations)
        warnings.extend(parsed.warnings)
    return PassiveDiscoveryConnectorResult(
        connector_name="dns_resolver",
        discoveries=tuple(_deduplicate_discoveries(discoveries)),
        relations=tuple(_deduplicate_relations(relations)),
        planned_commands=commands,
        warnings=tuple(warnings),
    )


def _parse_jsonl_hosts(
    stdout: str,
    *,
    connector_name: str,
    host_fields: tuple[str, ...],
    source_uri: str | None,
) -> PassiveDiscoveryConnectorResult:
    discoveries: list[DiscoveredAsset] = []
    relations: list[AssetRelation] = []
    warnings: list[str] = []
    skipped_status_lines = 0
    for line_number, raw_line in enumerate(stdout.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            document = json.loads(line)
        except json.JSONDecodeError as exc:
            # Amass v3 streams JSONL to stdout but also emits banner/status
            # text to the same stream when /dev/stdout is used.  Those lines are
            # expected noise: skip them silently instead of flooding the run
            # with one warning per line (they only matter when no JSONL exists).
            if connector_name == "amass_passive" and not line.startswith(("{", "[")):
                skipped_status_lines += 1
                continue
            warnings.append(f"{connector_name} JSONL line {line_number} could not be parsed: {exc.msg}")
            continue
        host = _first_string(document, host_fields)
        if not host:
            warnings.append(f"{connector_name} JSONL line {line_number} did not include a hostname")
            continue
        source_id = _source_id_for_jsonl(connector_name, document)
        risk_flags = _risk_flags_from_passive_document(document)
        discoveries.append(
            DiscoveredAsset(
                asset_type=AssetType.SUBDOMAIN,
                value=host,
                source_id=source_id,
                source_type=connector_name,
                source_uri=source_uri,
                risk_flags=risk_flags,
            )
        )
        relations.extend(_passive_relations_for_host(host, document))
    non_empty_lines = sum(1 for line in stdout.splitlines() if line.strip())
    if not discoveries and non_empty_lines == 0:
        warnings.append(
            f"{connector_name} produced no output; verify the command writes JSONL to stdout "
            "(e.g. amass v4 -json /dev/stdout; amass v5 removed this flag) and the binary is installed."
        )
    elif not discoveries:
        warnings.append(
            f"{connector_name} produced {non_empty_lines} line(s) but no hostname was parsed; "
            "check the JSONL schema or the tool's output target."
        )
    elif skipped_status_lines and connector_name == "amass_passive":
        warnings.append(
            f"{connector_name} printed {skipped_status_lines} non-JSON status line(s); "
            f"{len(discoveries)} JSONL discoveries were parsed."
        )
    return PassiveDiscoveryConnectorResult(
        connector_name=connector_name,
        discoveries=tuple(discoveries),
        relations=tuple(_deduplicate_relations(relations)),
        warnings=tuple(warnings),
    )


def _first_string(document: object, keys: tuple[str, ...]) -> str | None:
    if not isinstance(document, dict):
        return None
    for key in keys:
        value = document.get(key)
        if isinstance(value, str) and value.strip():
            return value
    return None


def _source_id_for_jsonl(connector_name: str, document: object) -> str:
    if not isinstance(document, dict):
        return connector_name
    source = document.get("source")
    if isinstance(source, str) and source.strip():
        return f"{connector_name}:{source.strip()}"
    sources = document.get("sources")
    if isinstance(sources, list):
        normalized = sorted({item.strip() for item in sources if isinstance(item, str) and item.strip()})
        if normalized:
            return f"{connector_name}:{','.join(normalized)}"
    return connector_name


def _passive_relations_for_host(host: str, document: object) -> tuple[AssetRelation, ...]:
    try:
        normalized_host = normalize_asset_value(AssetType.SUBDOMAIN, host)
    except ValueError:
        return ()
    from_asset_id = asset_id_for(AssetType.SUBDOMAIN, normalized_host)
    relations: list[AssetRelation] = []
    parent = registrable_domain(normalized_host)
    if parent != normalized_host:
        relations.append(
            _passive_relation(
                from_asset_id,
                RelationType.BELONGS_TO_DOMAIN,
                asset_id_for(AssetType.ROOT_DOMAIN, parent),
                confidence=0.95,
            )
        )
    for ip_value in _extract_ip_values(document):
        relations.append(
            _passive_relation(
                from_asset_id,
                RelationType.RESOLVES_TO,
                _external_node_id("ip", ip_value),
                confidence=0.7,
            )
        )
    for cname in _extract_cname_values(document):
        relations.append(
            _passive_relation(
                from_asset_id,
                RelationType.CNAME_TO,
                _external_node_id("cname", cname),
                confidence=0.75,
            )
        )
    for asn in _extract_asn_values(document):
        relations.append(
            _passive_relation(
                from_asset_id,
                RelationType.BELONGS_TO_ASN,
                _external_node_id("asn", asn),
                confidence=0.7,
            )
        )
    for cert_name in _extract_certificate_names(document):
        relations.append(
            _passive_relation(
                from_asset_id,
                RelationType.CERTIFICATE_NAMES,
                _external_node_id("cert-name", cert_name),
                confidence=0.75,
            )
        )
    return tuple(_deduplicate_relations(relations))


def _passive_relation(
    from_asset_id: str,
    relation_type: RelationType,
    to_asset_id: str,
    *,
    confidence: float,
) -> AssetRelation:
    digest = hashlib.sha256(f"{from_asset_id}:{relation_type.value}:{to_asset_id}".encode("utf-8")).hexdigest()[:20]
    return AssetRelation(
        relation_id=f"rel_{digest}",
        from_asset_id=from_asset_id,
        to_asset_id=to_asset_id,
        relation_type=relation_type,
        confidence=confidence,
    )


def _external_node_id(prefix: str, value: str) -> str:
    return f"{prefix}:{' '.join(value.strip().split()).lower()}"


def _extract_ip_values(document: object) -> tuple[str, ...]:
    values: list[str] = []
    for key in ("ip", "ips", "a", "aaaa", "address", "addresses"):
        values.extend(_extract_strings_for_key(document, key))
    return tuple(_dedupe(value.strip("[]") for value in values if _looks_like_ip(value.strip("[]"))))


def _extract_cname_values(document: object) -> tuple[str, ...]:
    values: list[str] = []
    for key in ("cname", "cnames", "cname_chain", "cname-chain", "target", "rrdata"):
        values.extend(_extract_strings_for_key(document, key))
    return tuple(_dedupe(value for value in (_normalize_dns_name(item) for item in values) if value))


def _extract_asn_values(document: object) -> tuple[str, ...]:
    values: list[str] = []
    for key in ("asn", "asn_number", "asn_num", "as", "autonomous_system"):
        values.extend(_extract_strings_for_key(document, key))
    normalized: list[str] = []
    for value in values:
        asn = _normalize_asn_value(value)
        if asn:
            normalized.append(asn)
    return tuple(_dedupe(normalized))


def _extract_certificate_names(document: object) -> tuple[str, ...]:
    values: list[str] = []
    for key in ("certificate_names", "cert_names", "san", "sans", "dns_names", "subject_alt_names"):
        values.extend(_extract_strings_for_key(document, key))
    return tuple(_dedupe(value for value in (_normalize_dns_name(item) for item in values) if value))


def _extract_strings_for_key(document: object, key: str) -> list[str]:
    values: list[str] = []
    if isinstance(document, dict):
        if key in document:
            values.extend(_flatten_strings(document.get(key)))
        for nested in document.values():
            values.extend(_extract_strings_for_key(nested, key))
    elif isinstance(document, list):
        for item in document:
            values.extend(_extract_strings_for_key(item, key))
    return values


def _flatten_strings(value: object) -> list[str]:
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    if isinstance(value, int):
        return [str(value)]
    if isinstance(value, dict):
        values: list[str] = []
        for nested in value.values():
            values.extend(_flatten_strings(nested))
        return values
    if isinstance(value, list):
        values: list[str] = []
        for item in value:
            values.extend(_flatten_strings(item))
        return values
    return []


def _risk_flags_from_passive_document(document: object) -> tuple[str, ...]:
    text = json.dumps(document, ensure_ascii=False, sort_keys=True).lower() if isinstance(document, (dict, list)) else ""
    flags: list[str] = []
    # Word-boundary matching only: a domain such as "nwafu.edu.cn" contains
    # the substring "waf" and must not be tagged as WAF-protected.
    if re.search(r"\b(?:cloudflare|akamai|fastly|cloudfront|cdn)\b", text):
        flags.append("cdn")
    if re.search(r"\b(?:waf|imperva|sucuri|aws waf)\b", text):
        flags.append("waf")
    if re.search(r"\b(?:herokuapp|github\.io|azurewebsites|vercel|netlify|pages\.dev)\b", text):
        flags.append("third_party_saas")
    if re.search(r"\b(?:amazonaws|azure|googleusercontent|cloudapp|digitaloceanspaces)\b", text):
        flags.append("cloud_shared_infra")
    if re.search(r"\bshared\b", text) and re.search(r"\bip\b", text):
        flags.append("shared_ip")
    if re.search(r"\bwildcard\b", text):
        flags.append("wildcard_dns")
    return tuple(_dedupe(flags))


def _normalize_dns_name(value: str) -> str | None:
    normalized = value.strip().strip(".").lower()
    if normalized.startswith("*."):
        normalized = normalized[2:]
    if not normalized or "." not in normalized or "/" in normalized or " " in normalized:
        return None
    if _looks_like_ip(normalized):
        return None
    return normalized


def _normalize_asn_value(value: str) -> str | None:
    cleaned = value.strip().upper()
    if cleaned.startswith("ASN"):
        cleaned = "AS" + cleaned[3:]
    digits = cleaned[2:] if cleaned.startswith("AS") else cleaned
    digits = "".join(char for char in digits if char.isdigit())
    if not digits:
        return None
    return f"AS{int(digits)}"


def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _dedupe(values: Iterable[str]) -> list[str]:
    return sorted({value.strip() for value in values if value and value.strip()})


def _deduplicate_relations(relations: Iterable[AssetRelation]) -> list[AssetRelation]:
    by_id = {relation.relation_id: relation for relation in relations}
    return [by_id[key] for key in sorted(by_id)]


def _deduplicate_discoveries(discoveries: Iterable[DiscoveredAsset]) -> list[DiscoveredAsset]:
    deduped: dict[tuple[AssetType, str, str, str], DiscoveredAsset] = {}
    for discovery in discoveries:
        normalized = normalize_asset_value(discovery.asset_type, discovery.value)
        key = (discovery.asset_type, normalized, discovery.source_type, discovery.source_id)
        deduped[key] = discovery.model_copy(update={"value": normalized})
    return sorted(deduped.values(), key=lambda item: (item.asset_type.value, item.value, item.source_type, item.source_id))


def _subfinder_command(domain: str) -> PassiveDiscoveryCommand:
    return PassiveDiscoveryCommand(
        connector_name="subfinder",
        argv=("subfinder", "-d", domain, "-silent", "-json"),
    )


def _amass_passive_command(domain: str) -> PassiveDiscoveryCommand:
    # amass treats the -json value as a *file path*: "-" would create a file
    # named "-" and leave stdout empty, silently yielding zero discoveries.
    # /dev/stdout is the POSIX way to stream JSONL lines to our captured
    # stdout on Kali.  This is the v3.x CLI; v4 and v5 removed -json and
    # standalone JSONL export, so the runner reports a targeted install hint
    # instead of generic tool misuse.
    return PassiveDiscoveryCommand(
        connector_name="amass_passive",
        argv=("amass", "enum", "-passive", "-d", domain, "-json", "/dev/stdout"),
    )


def _domain_from_command(command: PassiveDiscoveryCommand) -> str:
    try:
        domain_flag_index = command.argv.index("-d")
    except ValueError:
        return command.argv[-1]
    if domain_flag_index + 1 >= len(command.argv):
        return command.argv[-1]
    return command.argv[domain_flag_index + 1]


def _failure_warning(
    connector_name: str,
    host: str,
    result: PassiveDiscoveryCommandResult,
) -> str:
    base = (
        f"{connector_name} exited {result.exit_code} for {host}: "
        f"{result.stderr.strip()[:300]}"
    )
    if result.failure_class:
        base += f" [failure_class={result.failure_class}]"
    if result.repair_hint:
        base += f" [repair_hint={result.repair_hint}]"
    return base


def _looks_like_asn(value: str) -> bool:
    stripped = value.strip().upper()
    return stripped.startswith("AS") and stripped[2:].isdigit()


def _looks_like_cidr(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
        return "/" in value
    except ValueError:
        return False
