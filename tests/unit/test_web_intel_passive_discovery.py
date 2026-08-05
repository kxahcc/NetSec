from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))

from netsec_v2_contracts import AssetType, LayeredQuotas, ScopePolicySnapshot  # noqa: E402
from netsec_web_intel_agent import (  # noqa: E402
    DiscoveredAsset,
    PassiveDiscoveryCommand,
    PassiveDiscoveryCommandResult,
    PassiveDiscoveryProfile,
    PassiveDiscoverySeed,
    PassiveToolExecutionPolicy,
    PassiveDiscoveryWorker,
    ScopeSeedConnector,
    StaticDiscoveryConnector,
    SubfinderConnector,
    asset_id_for,
    parse_amass_jsonl,
    parse_subfinder_jsonl,
    passive_seed_from_scope,
)
from netsec_web_intel_agent.passive_discovery import (  # noqa: E402
    AmassPassiveConnector,
    _amass_passive_command,
    _dns_resolution_pass,
)


def scope_snapshot(*, passive_candidates: int = 10_000) -> ScopePolicySnapshot:
    return ScopePolicySnapshot(
        snapshot_id="scope-passive-1",
        engagement_id="eng-passive-1",
        allowed_roots=("Example.Test", "192.0.2.0/24", "AS64512"),
        quotas=LayeredQuotas(passive_candidates=passive_candidates),
    )


def test_passive_seed_from_scope_splits_domain_cidr_and_asn() -> None:
    seed = passive_seed_from_scope(scope_snapshot())

    assert seed.root_domains == ("example.test",)
    assert seed.cidrs == ("192.0.2.0/24",)
    assert seed.asns == ("AS64512",)


def test_parse_subfinder_jsonl_collects_hosts_and_warnings() -> None:
    parsed = parse_subfinder_jsonl(
        "\n".join(
            (
                '{"host":"WWW.Example.Test","source":"crtsh"}',
                '{"domain":"api.example.test","sources":["alienvault","crtsh"]}',
                '{"not_host":"missing"}',
                "not-json",
            )
        ),
        source_uri="subfinder -d example.test -json",
    )

    assert [discovery.value for discovery in parsed.discoveries] == ["WWW.Example.Test", "api.example.test"]
    assert parsed.discoveries[0].source_id == "subfinder:crtsh"
    assert parsed.discoveries[1].source_id == "subfinder:alienvault,crtsh"
    assert len(parsed.warnings) == 2


def test_all_generated_passive_commands_are_policy_allowed() -> None:
    policy = PassiveToolExecutionPolicy()
    seed = PassiveDiscoverySeed(
        scope_snapshot_id="scope-passive-allowlist",
        root_domains=("example.test",),
        discovery_root_domains=("example.test",),
    )
    profile = PassiveDiscoveryProfile(dry_run=True)
    commands: list[PassiveDiscoveryCommand] = []
    commands.extend(SubfinderConnector().collect(seed, profile=profile).planned_commands)
    commands.extend(AmassPassiveConnector().collect(seed, profile=profile).planned_commands)
    commands.extend(
        _dns_resolution_pass(
            ("www.example.test",),
            profile=profile,
            runner=None,
            scope_roots=("example.test",),
        ).planned_commands
    )
    binaries = {command.argv[0] for command in commands}

    assert {"subfinder", "amass", "dig"} <= binaries
    assert binaries <= set(policy.allowed_binaries)


def test_parse_subfinder_jsonl_extracts_dns_asn_certificate_relations_and_boundary_flags() -> None:
    parsed = parse_subfinder_jsonl(
        '{"host":"WWW.Example.Test","source":"crtsh","ip":"198.51.100.10",'
        '"cname":"edge.vendor.test","asn":{"number":"AS64500"},'
        '"certificate_names":["www.example.test","api.example.test"],'
        '"provider":"CloudFront shared edge"}',
        source_uri="subfinder -d example.test -json",
    )

    relation_pairs = {(relation.relation_type.value, relation.to_asset_id) for relation in parsed.relations}

    assert parsed.discoveries[0].risk_flags == ("cdn", "shared_ip")
    assert ("resolves_to", "ip:198.51.100.10") in relation_pairs
    assert ("cname_to", "cname:edge.vendor.test") in relation_pairs
    assert ("belongs_to_asn", "asn:as64500") in relation_pairs
    assert ("certificate_names", "cert-name:api.example.test") in relation_pairs


def test_parse_amass_jsonl_uses_name_field() -> None:
    parsed = parse_amass_jsonl('{"name":"dev.example.test","source":"dns"}')

    assert len(parsed.discoveries) == 1
    assert parsed.discoveries[0].value == "dev.example.test"
    assert parsed.discoveries[0].source_type == "amass_passive"


def test_amass_command_streams_jsonl_to_stdout() -> None:
    command = _amass_passive_command("example.test")
    assert command.argv[:2] == ("amass", "enum")
    assert command.argv[-2:] == ("-json", "/dev/stdout")


def test_parse_amass_jsonl_detects_unsupported_usage_and_reports_install_hint() -> None:
    parsed = parse_amass_jsonl(
        "Usage: amass enum [options] -d DOMAIN\nflag provided but not defined: -json"
    )

    assert parsed.discoveries == ()
    assert any("v3.23.0" in warning for warning in parsed.warnings)


def test_parse_amass_jsonl_skips_banner_status_lines_silently() -> None:
    parsed = parse_amass_jsonl(
        ".+++:.\n"
        "+W@@@@@@8  OWASP Amass banner line\n"
        '{"name":"dev.example.test","source":"dns"}\n'
        '{"name":"api.example.test","source":"dns"}\n'
        "Discoveries are being migrated into the local database\n"
    )

    assert [item.value for item in parsed.discoveries] == ["dev.example.test", "api.example.test"]
    assert not any("could not be parsed" in warning for warning in parsed.warnings)
    assert any("non-JSON status line" in warning for warning in parsed.warnings)


def test_parse_jsonl_empty_output_reports_actionable_warning() -> None:
    parsed = parse_amass_jsonl("")
    assert parsed.discoveries == ()
    assert any("produced no output" in warning for warning in parsed.warnings)


def test_parse_amass_jsonl_extracts_address_relations_from_nested_output() -> None:
    parsed = parse_amass_jsonl(
        '{"name":"dev.example.test","source":"dns",'
        '"addresses":[{"ip":"203.0.113.5","asn":64501,"desc":"Example Cloud"}],'
        '"dns_records":[{"type":"CNAME","rrdata":"dev.cdn.example.net"}]}'
    )

    relation_pairs = {(relation.relation_type.value, relation.to_asset_id) for relation in parsed.relations}

    assert ("resolves_to", "ip:203.0.113.5") in relation_pairs
    assert ("belongs_to_asn", "asn:as64501") in relation_pairs
    assert ("cname_to", "cname:dev.cdn.example.net") in relation_pairs


def test_passive_discovery_worker_deduplicates_and_enforces_passive_quota() -> None:
    worker = PassiveDiscoveryWorker(
        connectors=(
            ScopeSeedConnector(),
            StaticDiscoveryConnector(
                (
                    DiscoveredAsset(
                        asset_type=AssetType.SUBDOMAIN,
                        value="A.Example.Test",
                        source_id="fixture-1",
                        source_type="fixture",
                    ),
                    DiscoveredAsset(
                        asset_type=AssetType.SUBDOMAIN,
                        value="a.example.test",
                        source_id="fixture-1",
                        source_type="fixture",
                    ),
                )
            ),
        )
    )

    result = worker.run(scope_snapshot(passive_candidates=1))

    assert result.truncated is True
    assert len(result.discoveries) == 1
    assert "passive candidate quota truncated" in result.warnings[-1]


def test_passive_discovery_worker_dry_run_plans_tool_commands_without_runner() -> None:
    worker = PassiveDiscoveryWorker(connectors=(SubfinderConnector(),))

    result = worker.run(scope_snapshot(), profile=PassiveDiscoveryProfile(dry_run=True))

    assert len(result.discoveries) == 0
    assert result.planned_commands[0].argv == ("subfinder", "-d", "example.test", "-silent", "-json")


class FakeRunner:
    def run(self, command: PassiveDiscoveryCommand) -> PassiveDiscoveryCommandResult:
        return PassiveDiscoveryCommandResult(
            command=command,
            exit_code=0,
            stdout='{"host":"runner.example.test","source":"fixture"}',
        )


class FailingRunner:
    def run(self, command: PassiveDiscoveryCommand) -> PassiveDiscoveryCommandResult:
        return PassiveDiscoveryCommandResult(command=command, exit_code=1, stderr="rate limited")


def test_passive_discovery_worker_can_execute_with_injected_runner() -> None:
    worker = PassiveDiscoveryWorker(connectors=(SubfinderConnector(),), runner=FakeRunner())

    result = worker.run(scope_snapshot(), profile=PassiveDiscoveryProfile(dry_run=False))

    assert [discovery.value for discovery in result.discoveries] == ["runner.example.test"]
    assert result.planned_commands[0].connector_name == "subfinder"


def test_passive_discovery_worker_carries_relation_matrix_for_ingested_candidates() -> None:
    parsed = parse_subfinder_jsonl(
        '{"host":"related.example.test","ip":"198.51.100.20","cname":"edge.example.net"}'
    )
    worker = PassiveDiscoveryWorker(
        connectors=(
            StaticDiscoveryConnector(parsed.discoveries, name="subfinder_fixture", relations=parsed.relations),
        )
    )

    result = worker.run(scope_snapshot(), profile=PassiveDiscoveryProfile(dry_run=False))

    assert [discovery.value for discovery in result.discoveries] == ["related.example.test"]
    assert {(relation.relation_type.value, relation.to_asset_id) for relation in result.relations} == {
        ("belongs_to_domain", asset_id_for(AssetType.ROOT_DOMAIN, "example.test")),
        ("cname_to", "cname:edge.example.net"),
        ("resolves_to", "ip:198.51.100.20"),
    }


def test_passive_discovery_tool_failure_warning_mentions_domain() -> None:
    worker = PassiveDiscoveryWorker(connectors=(SubfinderConnector(),), runner=FailingRunner())

    result = worker.run(
        scope_snapshot(),
        profile=PassiveDiscoveryProfile(dry_run=False, include_dns_resolution=False),
    )

    assert result.discoveries == ()
    assert result.warnings == ("subfinder exited 1 for example.test: rate limited",)
