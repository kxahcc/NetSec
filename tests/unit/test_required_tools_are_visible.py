"""A tool the role *requires* but the policy hides is a silent capability loss (C.67).

The platform keeps two lists for the same question -- "which tools does this role need?":

* `_HOST_PENTEST_REQUIRED_CATALOG_IDS` / `_WEB_ASSET_REQUIRED_CATALOG_IDS` (what the model
  must see, written to be the root fix for "sqlmap/zap/ffuf/nuclei/browser/payload were
  never visible in the initial catalog");
* the safety policy's `allowed_tool_groups`.

Measured 2026-09-19, they disagree by 18 of 30 (host) and 19 of 30 (stage 1): the stage-1
lane cannot see katana/naabu/dnsx/subfinder/httpx/whatweb -- its own scanning channels --
and the host lane cannot see curl/httpx/ffuf/nuclei/zap.  Both lists are deliberate, so the
disagreement is a decision somebody has to make; until it is made, this test keeps the gap
*counted* instead of silent: the recorded list must not grow, and shrinking it is progress.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "api"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from fastapi.testclient import TestClient  # noqa: E402
from netsec_control_plane import create_app  # noqa: E402
from netsec_control_plane import tool_capabilities as capabilities  # noqa: E402
from netsec_control_plane.store import InMemoryControlPlaneStore  # noqa: E402

#: Required for the role, hidden by the policy on 2026-09-19.  Each entry names a group the
#: policy does not allow: web probes sit in ``web_surface_safe_probe`` (allowed for the
#: stage-1 role only), the ZAP/CVE/secret tools fall through to a category the policy never
#: names.  The list must shrink; it must not grow.
_KNOWN_HIDDEN: dict[str, tuple[str, ...]] = {
    "host_pentest": (
        "arjun_parameter_discovery",
        "curl_http_probe",
        "feroxbuster_content_discovery",
        "ffuf_content_discovery",
        "gobuster_content_discovery",
        "httpx_probe",
        "hydra_configured_credential_check",
        "hydra_wordlist_brute",
        "nuclei_fingerprint",
        "nuclei_safe_templates",
        "payload_generate",
        "secret_scan_run",
        "wfuzz_parameter_fuzz",
        "whatweb_fingerprint",
        "zap_active_scan",
        "zap_findings",
        "zap_spider",
        "zap_status",
    ),
    "web_asset_intelligence": (
        "arjun_parameter_discovery",
        "asnmap_lookup",
        "cdncheck_probe",
        "dnsx_probe",
        "feroxbuster_content_discovery",
        "ffuf_content_discovery",
        "gobuster_content_discovery",
        "httpx_probe",
        "katana_crawl",
        "naabu_top_ports",
        "nuclei_fingerprint",
        "nuclei_safe_templates",
        "payload_generate",
        "secret_scan_run",
        "subfinder_passive",
        "tlsx_probe",
        "urlfinder_extract",
        "wfuzz_parameter_fuzz",
        "whatweb_fingerprint",
    ),
}

_REQUIRED: dict[str, frozenset[str]] = {
    "host_pentest": capabilities._HOST_PENTEST_REQUIRED_CATALOG_IDS,
    "web_asset_intelligence": capabilities._WEB_ASSET_REQUIRED_CATALOG_IDS,
}


def _hidden_required(role: str) -> list[str]:
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    engagement_id = f"eng-required-{role}"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    catalog = client.post(
        f"/engagements/{engagement_id}/agent-tools:inspect",
        json={"agent_role": role, "include_unregistered": True},
    ).json()
    visible = {
        str(item.get("tool_id"))
        for bucket in ("bootstrap_tools", "callable_tools", "gated_tools")
        for item in (catalog.get(bucket) or ())
    }
    return sorted(tool for tool in _REQUIRED[role] if tool not in visible)


def test_no_required_tool_disappears_without_being_counted() -> None:
    for role, recorded in _KNOWN_HIDDEN.items():
        measured = _hidden_required(role)
        assert measured == sorted(recorded), (
            f"{role}: the set of required-but-hidden tools changed.\n"
            f"  newly hidden: {sorted(set(measured) - set(recorded))}\n"
            f"  newly visible: {sorted(set(recorded) - set(measured))}\n"
            "A new one is a capability that silently left the Agent's reach; a removed one is "
            "progress -- update this list in the same commit."
        )
