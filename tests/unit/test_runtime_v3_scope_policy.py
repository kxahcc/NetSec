from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime.scope import (  # noqa: E402
    PolicyEngine,
    ScopeEnvelope,
)
from netsec_runtime_v3_contracts import CapabilityDescriptor  # noqa: E402


def test_network_scope_binds_scheme_host_port_and_path_prefix() -> None:
    scope = ScopeEnvelope(("https://target.test:8443/base",))

    allowed = scope.authorize("https://target.test:8443/base/items?q=1")
    assert allowed.allowed is True
    assert allowed.normalized_target == "https://target.test:8443/base/items?q=1"

    for target in (
        "http://target.test:8443/base/items",
        "https://target.test/base/items",
        "https://other.test:8443/base/items",
        "https://target.test:8443/other",
        "https://target.test:8443/base/../private",
        "https://target.test:8443/base/..\\private",
        "https://target.test:8443/base/%2e%2e%5cprivate",
    ):
        assert scope.authorize(target).allowed is False, target


def test_scheme_less_host_port_scope_is_parsed_without_collapsing_port() -> None:
    scope = ScopeEnvelope(("target.test:9000/base",))

    assert scope.authorize("target.test:9000/base/child").allowed is True
    assert scope.authorize("target.test:9001/base/child").allowed is False


def test_default_http_and_https_ports_are_normalized() -> None:
    https_scope = ScopeEnvelope(("https://target.test/base",))
    http_scope = ScopeEnvelope(("http://target.test/base",))

    assert https_scope.authorize("https://target.test:443/base/child").allowed is True
    assert https_scope.authorize("https://target.test:8443/base/child").allowed is False
    assert http_scope.authorize("http://target.test:80/base/child").allowed is True
    assert http_scope.authorize("http://target.test:8080/base/child").allowed is False

    canonical = https_scope.authorize(
        "https://TARGET.test:443/base/child?q=1"
    ).normalized_target
    equivalent = https_scope.authorize(
        "https://target.test/base/child?q=1"
    ).normalized_target
    assert canonical == equivalent == "https://target.test/base/child?q=1"


def test_cidr_scope_allows_only_addresses_inside_the_network() -> None:
    scope = ScopeEnvelope(("192.0.2.0/24",))

    assert scope.authorize("192.0.2.15:443").allowed is True
    assert scope.authorize("https://192.0.2.200/api").allowed is True
    assert scope.authorize("192.0.2.64/27").allowed is True
    assert scope.authorize("192.0.3.1").allowed is False
    assert scope.authorize("198.51.100.1").allowed is False
    assert scope.authorize("192.0.2.64").normalized_target == "192.0.2.64"


def test_cidr_scope_rejects_the_other_ip_version_without_crashing() -> None:
    ipv4 = ScopeEnvelope(("192.0.2.0/24",))
    ipv6 = ScopeEnvelope(("2001:db8::/32",))

    assert ipv4.authorize("2001:db8::1").allowed is False
    assert ipv4.authorize("2001:db8::/48").allowed is False
    assert ipv6.authorize("192.0.2.1").allowed is False
    assert ipv6.authorize("192.0.2.0/24").allowed is False


def test_scope_hash_handles_mixed_default_and_explicit_ports() -> None:
    scope = ScopeEnvelope(("example.test", "example.test:8443"))
    first = PolicyEngine(scope=scope).scope_hash
    second = PolicyEngine(scope=scope).scope_hash

    assert len(first) == 64
    assert first == second


def test_wildcard_domain_scope_does_not_authorize_the_apex_or_suffix_tricks() -> None:
    scope = ScopeEnvelope(("https://*.example.test/app",))

    assert scope.authorize("https://api.example.test/app/items").allowed is True
    assert scope.authorize("https://deep.api.example.test/app").allowed is True
    assert scope.authorize("https://example.test/app").allowed is False
    assert scope.authorize("https://notexample.test/app").allowed is False
    assert scope.authorize("https://example.test.evil/app").allowed is False


def test_bare_host_scope_authorizes_same_host_any_scheme_port_without_widening() -> None:
    scope = ScopeEnvelope(("app.example.test",))

    assert scope.authorize("https://app.example.test/").allowed is True
    assert scope.authorize("http://app.example.test:8080/items").allowed is True
    assert scope.authorize("https://api.app.example.test/").allowed is False
    assert scope.authorize("https://notapp.example.test/").allowed is False


def test_empty_scope_denies_all_scoped_targets() -> None:
    decision = ScopeEnvelope(()).authorize("https://target.test")

    assert decision.allowed is False
    assert "empty" in decision.reason.casefold()


def test_workspace_policy_rejects_path_escape(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    inside = workspace / "notes.txt"
    inside.write_text("ok", encoding="utf-8")
    capability = CapabilityDescriptor(
        capability_id="files.read",
        domains=("files",),
        description="Read a workspace file.",
        scope_type="workspace",
    )
    engine = PolicyEngine(scope=ScopeEnvelope(()), workspace=workspace)

    assert engine.evaluate(capability, str(inside)).allowed is True
    assert engine.evaluate(capability, str(tmp_path / "outside.txt")).allowed is False
