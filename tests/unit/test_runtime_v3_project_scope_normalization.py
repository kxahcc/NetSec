from __future__ import annotations

import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
for relative in (
    "packages/contracts",
    "services/control_plane",
    "services/web_intel",
):
    sys.path.insert(0, str(ROOT / relative))

from agent.runtime.scope import ScopeEnvelope  # noqa: E402
from netsec_control_plane.runtime_v3_project_scope import (  # noqa: E402
    classify_scope_roots,
    expand_project_scope_roots,
    normalize_scope_roots,
)
from netsec_control_plane.runtime_v3_product_models import (  # noqa: E402
    ProjectScopeSnapshot,
)
from netsec_control_plane.runtime_v3_product_scope import (  # noqa: E402
    authorize_product_scope,
)
from netsec_control_plane.control_plane_errors import (  # noqa: E402
    ControlPlaneContractError,
)


def test_project_scope_preserves_schemeless_endpoints_ipv6_and_wildcards() -> None:
    classified = classify_scope_roots(
        (
            "example.test:8443/api",
            "10.0.0.5:443/admin",
            "example.test/docs",
            "2001:db8::1",
            "[2001:db8::2]:9443/ops",
            "*.corp.example.test",
            "192.0.2.0/24",
            "AS64500",
        )
    )
    domains, endpoints, cidrs, asns = classified
    assert "2001:db8::1" in domains
    assert set(endpoints) == {
        "10.0.0.5:443/admin",
        "example.test:8443/api",
        "example.test/docs",
        "[2001:db8::2]:9443/ops",
        "*.corp.example.test",
    }
    assert cidrs == ("192.0.2.0/24",)
    assert asns == ("AS64500",)
    normalized = normalize_scope_roots(
        (
            "example.test:8443/api",
            "2001:db8::1",
            "[2001:db8::2]:9443/ops",
            "*.corp.example.test",
        )
    )
    assert normalized == (
        "*.corp.example.test",
        "2001:db8::1",
        "[2001:db8::2]:9443/ops",
        "example.test:8443/api",
    )

    scope = ScopeEnvelope(expand_project_scope_roots(normalized))
    exact = scope.authorize("example.test:8443/api/items?q=1")
    assert exact.allowed
    assert exact.normalized_target == "example.test:8443/api/items?q=1"
    assert not scope.authorize("example.test:8444/api/items").allowed
    assert not scope.authorize("example.test:8443/other").allowed
    assert scope.authorize("[2001:db8::2]:9443/ops/child").allowed
    assert not scope.authorize("[2001:db8::2]:9444/ops").allowed
    assert scope.authorize("deploy.corp.example.test").allowed
    assert not scope.authorize("corp.example.test").allowed
    assert not scope.authorize("notcorp.example.test").allowed
    assert not scope.authorize("corp.example.test.evil.test").allowed


def test_project_scope_rejects_credentials_parent_paths_and_invalid_endpoints() -> None:
    for invalid in (
        "https://user:pass@example.test/api",
        "https://user@example.test/api",
        "example.test:99999",
        "example.test:443/../admin",
        "192.0.2.0/33",
        "ftp://example.test",
        "/etc/passwd",
        "example.test\\admin",
    ):
        with pytest.raises(ValueError):
            classify_scope_roots((invalid,))

    normalized = normalize_scope_roots(
        (
            "https://example.test/api?token=scope-secret&q=1",
            "example.test:8443/items?password=query-secret",
        )
    )
    rendered = " ".join(normalized)
    assert "scope-secret" not in rendered
    assert "query-secret" not in rendered
    assert normalized == (
        "example.test:8443/items",
        "https://example.test/api",
    )


def test_scope_canonical_target_redacts_sensitive_query_and_rejects_userinfo() -> None:
    web = ScopeEnvelope(("https://example.test/api",))
    decision = web.authorize(
        "https://example.test/api/items?token=top-secret&q=1"
    )
    assert decision.allowed
    assert decision.normalized_target == (
        "https://example.test/api/items?token=[REDACTED]&q=1"
    )
    assert "top-secret" not in decision.normalized_target

    credential_url = web.authorize("https://alice:url-secret@example.test/api/items")
    assert credential_url.allowed is False
    assert "credentials" in credential_url.reason.casefold()

    schemeless = ScopeEnvelope(("example.test:8443/api",))
    query = schemeless.authorize(
        "example.test:8443/api?api_key=api-secret&page=2&x=Bearer bearer-secret"
    )
    assert query.allowed
    assert query.normalized_target == (
        "example.test:8443/api?api_key=[REDACTED]&page=2&x=[REDACTED]"
    )
    assert "api-secret" not in query.normalized_target
    assert "bearer-secret" not in query.normalized_target


def test_product_scope_authorization_returns_canonical_redacted_target() -> None:
    snapshot = ProjectScopeSnapshot(
        snapshot_id="scope-g52a",
        project_id="project-g52a",
        title="G5.2A scope",
        allowed_roots=("example.test",),
    )
    target, roots = authorize_product_scope(
        scope_snapshot=snapshot,
        requested_targets=(
            "https://example.test/path?token=scope-target-secret&q=1",
        ),
    )

    assert target == "https://example.test/path?token=[REDACTED]&q=1"
    assert "scope-target-secret" not in target
    assert roots == ("example.test", "*.example.test")
    with pytest.raises(ControlPlaneContractError, match="outside project scope"):
        authorize_product_scope(
            scope_snapshot=snapshot,
            requested_targets=("https://outside.test/path",),
        )
    with pytest.raises(ControlPlaneContractError, match="outside project scope"):
        authorize_product_scope(
            scope_snapshot=snapshot,
            requested_targets=("https://alice:secret@example.test/path",),
        )
