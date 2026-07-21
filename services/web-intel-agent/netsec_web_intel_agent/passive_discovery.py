from __future__ import annotations

import ipaddress
import json
from collections.abc import Iterable, Sequence
from typing import Protocol

from pydantic import BaseModel, ConfigDict, Field

from netsec_v2_contracts import AssetType, ScopePolicySnapshot

from .normalization import DiscoveredAsset, normalize_asset_value


class PassiveDiscoverySeed(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    scope_snapshot_id: str = Field(min_length=1)
    root_domains: tuple[str, ...] = Field(default_factory=tuple)
    cidrs: tuple[str, ...] = Field(default_factory=tuple)
    asns: tuple[str, ...] = Field(default_factory=tuple)


class PassiveDiscoveryProfile(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    connector_names: tuple[str, ...] = Field(default_factory=tuple)
    dry_run: bool = True
    include_scope_seeds: bool = True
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


class PassiveDiscoveryConnectorResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    connector_name: str = Field(min_length=1)
    discoveries: tuple[DiscoveredAsset, ...] = Field(default_factory=tuple)
    planned_commands: tuple[PassiveDiscoveryCommand, ...] = Field(default_factory=tuple)
    warnings: tuple[str, ...] = Field(default_factory=tuple)


class PassiveDiscoveryRunResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    seed: PassiveDiscoverySeed
    discoveries: tuple[DiscoveredAsset, ...] = Field(default_factory=tuple)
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
        source_id = f"scope:{seed.scope_snapshot_id}"
        for domain in seed.root_domains:
            discoveries.append(
                DiscoveredAsset(
                    asset_type=AssetType.ROOT_DOMAIN,
                    value=domain,
                    source_id=source_id,
                    source_type=self.name,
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
        return PassiveDiscoveryConnectorResult(connector_name=self.name, discoveries=tuple(discoveries))


class StaticDiscoveryConnector:
    def __init__(self, discoveries: Sequence[DiscoveredAsset], *, name: str = "static_fixture") -> None:
        self.name = name
        self._discoveries = tuple(discoveries)

    def collect(
        self,
        seed: PassiveDiscoverySeed,
        *,
        profile: PassiveDiscoveryProfile,
        runner: PassiveCommandRunner | None = None,
    ) -> PassiveDiscoveryConnectorResult:
        return PassiveDiscoveryConnectorResult(connector_name=self.name, discoveries=self._discoveries)


class SubfinderConnector:
    name = "subfinder"

    def collect(
        self,
        seed: PassiveDiscoverySeed,
        *,
        profile: PassiveDiscoveryProfile,
        runner: PassiveCommandRunner | None = None,
    ) -> PassiveDiscoveryConnectorResult:
        commands = tuple(_subfinder_command(domain) for domain in seed.root_domains)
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
                warnings.append(f"subfinder exited {result.exit_code} for {_domain_from_command(command)}: {result.stderr.strip()}")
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
        commands = tuple(_amass_passive_command(domain) for domain in seed.root_domains)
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
                warnings.append(f"amass exited {result.exit_code} for {_domain_from_command(command)}: {result.stderr.strip()}")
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
        all_discoveries = _deduplicate_discoveries(
            discovery for result in connector_results for discovery in result.discoveries
        )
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
        return PassiveDiscoveryRunResult(
            seed=seed,
            discoveries=discoveries,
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
    cidrs: list[str] = []
    asns: list[str] = []
    for root in scope_snapshot.allowed_roots:
        if _looks_like_asn(root):
            asns.append(normalize_asset_value(AssetType.ASN, root))
            continue
        if _looks_like_cidr(root):
            cidrs.append(normalize_asset_value(AssetType.CIDR, root))
            continue
        domains.append(normalize_asset_value(AssetType.ROOT_DOMAIN, root))
    return PassiveDiscoverySeed(
        scope_snapshot_id=scope_snapshot.snapshot_id,
        root_domains=tuple(sorted(set(domains))),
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


def parse_amass_jsonl(stdout: str, *, source_uri: str | None = None) -> PassiveDiscoveryConnectorResult:
    return _parse_jsonl_hosts(
        stdout,
        connector_name="amass_passive",
        host_fields=("name", "host", "domain"),
        source_uri=source_uri,
    )


def _parse_jsonl_hosts(
    stdout: str,
    *,
    connector_name: str,
    host_fields: tuple[str, ...],
    source_uri: str | None,
) -> PassiveDiscoveryConnectorResult:
    discoveries: list[DiscoveredAsset] = []
    warnings: list[str] = []
    for line_number, raw_line in enumerate(stdout.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            document = json.loads(line)
        except json.JSONDecodeError as exc:
            warnings.append(f"{connector_name} JSONL line {line_number} could not be parsed: {exc.msg}")
            continue
        host = _first_string(document, host_fields)
        if not host:
            warnings.append(f"{connector_name} JSONL line {line_number} did not include a hostname")
            continue
        source_id = _source_id_for_jsonl(connector_name, document)
        discoveries.append(
            DiscoveredAsset(
                asset_type=AssetType.SUBDOMAIN,
                value=host,
                source_id=source_id,
                source_type=connector_name,
                source_uri=source_uri,
            )
        )
    return PassiveDiscoveryConnectorResult(
        connector_name=connector_name,
        discoveries=tuple(discoveries),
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
    return PassiveDiscoveryCommand(
        connector_name="amass_passive",
        argv=("amass", "enum", "-passive", "-d", domain, "-json", "-"),
    )


def _domain_from_command(command: PassiveDiscoveryCommand) -> str:
    try:
        domain_flag_index = command.argv.index("-d")
    except ValueError:
        return command.argv[-1]
    if domain_flag_index + 1 >= len(command.argv):
        return command.argv[-1]
    return command.argv[domain_flag_index + 1]


def _looks_like_asn(value: str) -> bool:
    stripped = value.strip().upper()
    return stripped.startswith("AS") and stripped[2:].isdigit()


def _looks_like_cidr(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
        return "/" in value
    except ValueError:
        return False
