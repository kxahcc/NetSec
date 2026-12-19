"""Credentials belong to a *service*, not to a connector.

Real inventory of the three shipped connectors: Shodan is used by 3 tools in
``cve`` and 4 in ``osint``, the GitHub token by all 39 ``github-security`` tools
plus ``cve``'s ``ghsa_*``, while KEV/EPSS/OSV/CWE/whois/DNS/crt.sh and friends
need no credential at all.  Attaching keys to the connector (the first
implementation) made every listed tool look usable as soon as its server was
approved, which is what the operator saw as "everything is available".
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.credential_providers import (  # noqa: E402
    tool_credential_verdict,
    provider_rows,
)


def _verdict(server: str, tool: str, description: str = "", configured=()):
    return tool_credential_verdict(server, tool, description, configured=configured)


def test_public_sources_are_ready_and_named_as_public() -> None:
    for server, tool in (
        ("cve", "kev_search"),
        ("cve", "epss_score"),
        ("cve", "osv_get"),
        ("cve", "cwe_lookup"),
        ("cve", "circl_cve"),
        ("cve", "nuclei_check"),
        ("osint", "dns_lookup"),
        ("osint", "whois_domain"),
        ("osint", "crtsh_search"),
        ("osint", "wayback_urls"),
        ("osint", "geoip_lookup"),
    ):
        verdict = _verdict(server, tool)
        assert verdict.mode == "ready", f"{server}/{tool} should not need a credential"
        assert verdict.source == "public"


def test_required_provider_blocks_and_optional_provider_degrades() -> None:
    blocked = _verdict("cve", "shodan_product")
    assert blocked.mode == "blocked"
    assert blocked.missing == ("SHODAN_API_KEY",)
    assert blocked.required == ("SHODAN_API_KEY",)

    # The same service drives the other connector's tools: providers are cross-server.
    assert _verdict("osint", "shodan_host").missing == ("SHODAN_API_KEY",)
    assert _verdict("github-security", "github_run_all").missing == ("GITHUB_TOKEN",)
    assert _verdict("cve", "ghsa_search").missing == ("GITHUB_TOKEN",)

    degraded = _verdict("cve", "nvd_search")
    assert degraded.mode == "degraded"
    assert degraded.required == ()
    assert degraded.missing == ("NVD_API_KEY",)
    assert "NVD key" in "" or degraded.optional == ("NVD_API_KEY",)


def test_configuring_the_key_flips_the_state() -> None:
    assert _verdict("osint", "shodan_host").mode == "blocked"
    ready = _verdict("osint", "shodan_host", configured=("SHODAN_API_KEY",))
    assert ready.mode == "ready"
    assert ready.missing == ()

    degraded = _verdict("cve", "nvd_search", configured=("NVD_API_KEY",))
    assert degraded.mode == "ready"


def test_an_unknown_server_that_names_a_credential_is_detected_not_passed() -> None:
    """"If I add a new MCP server, the system must tell me what to configure."""

    verdict = _verdict(
        "brand-new-server",
        "abuse_report",
        "Query abuse reports. Requires an ABUSEIPDB_API_KEY to be set.",
    )
    assert verdict.mode == "blocked", "a named credential must not be treated as available"
    assert verdict.required == ("ABUSEIPDB_API_KEY",)
    assert verdict.source == "auto_detected"

    configured = _verdict(
        "brand-new-server",
        "abuse_report",
        "Query abuse reports. Requires an ABUSEIPDB_API_KEY to be set.",
        configured=("ABUSEIPDB_API_KEY",),
    )
    assert configured.mode == "ready"


def test_a_tool_that_only_claims_to_need_a_credential_is_not_ready() -> None:
    verdict = _verdict("mystery", "do_thing", "This tool requires an API key to run.")
    assert verdict.mode == "unverified"
    assert verdict.source == "unclassified"
    assert verdict.mode != "ready"


def test_an_unclassified_tool_is_unverified_not_a_public_source() -> None:
    """The last silent-availability hole: unknown means unknown.

    A brand-new MCP server whose tool matches no rule and names no credential
    used to be labelled a public source and shown as ready.  Unknown tools are
    now unverified until an operator or a rule declares what they need, while
    the genuinely public families stay ready.
    """

    unknown = _verdict("brand-new-server", "frobnicate", "Does something unspecified.")
    assert unknown.mode == "unverified"
    assert unknown.source == "unclassified"
    assert unknown.providers == ()

    for server, tool in (
        ("osint", "dns_lookup"),
        ("osint", "whois_domain"),
        ("osint", "crtsh_search"),
        ("osint", "wayback_urls"),
        ("osint", "m365_tenant"),
        ("cve", "kev_search"),
        ("cve", "cwe_lookup"),
    ):
        verdict = _verdict(server, tool)
        assert verdict.mode == "ready", f"{server}/{tool} is a public source"
        assert verdict.source == "public"


def test_provider_rows_report_state_and_where_to_get_keys() -> None:
    rows = {row["provider_id"]: row for row in provider_rows(configured=("GITHUB_TOKEN",))}
    assert rows["github"]["state"] == "ready"
    assert rows["github"]["configured"] is True
    assert rows["shodan"]["state"] == "blocked"
    assert rows["nvd"]["state"] == "degraded"
    assert rows["shodan"]["source_url"].startswith("https://")
    assert "public" not in rows


def test_local_tools_ship_with_working_defaults() -> None:
    """"Local tools are the system's own: ZAP and Metasploit come ready.

    Their defaults live in configs/shared/runtime.defaults.yaml (loopback-only RPC
    password ``netsec-pass``, local ZAP key), so their state starts at ready and
    an operator only overrides the secret through MSF_RPC_PASS /
    NETSEC_ZAP_API_KEY.
    """

    from netsec_control_plane.credential_providers import local_tool_rows

    rows = {row["provider_id"]: row for row in local_tool_rows(configured=())}
    assert rows["local:metasploit"]["state"] == "ready"
    assert rows["local:metasploit"]["address"] == "127.0.0.1:55552"
    assert rows["local:zap"]["state"] == "ready"
    assert rows["local:zap"]["address"] == "http://127.0.0.1:8080"
    assert rows["local:zap"]["keys"][0]["name"] == "NETSEC_ZAP_API_KEY"
    # Burp is disabled by default and therefore reported as such, not as "broken".
    assert rows["local:burp"]["state"] == "disabled"
    assert "本地默认凭据已就绪" in rows["local:zap"]["purpose"]
