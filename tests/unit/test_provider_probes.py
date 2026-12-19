"""Usability probes are declarations, and a wrong endpoint must never look like a bad key.

Four services (Censys, VulnCheck, Vulners, AttackerKB) used to answer only
"reachable + unknown".  Two failure modes had to be avoided while adding real
probes: inventing an endpoint/auth shape (which reports a good key as rejected)
and defaulting an unproven service to green.
"""

from __future__ import annotations

import sys
import urllib.error
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane import provider_checks  # noqa: E402


def _stub_get(monkeypatch, *, status=200, body="{}", error=None, capture=None):
    def fake_get(url, headers=None, timeout=None, *, method="GET", data=None):
        if capture is not None:
            capture.update(
                {"url": url, "headers": dict(headers or {}), "method": method, "data": data}
            )
        if error is not None:
            raise error
        return status, body

    monkeypatch.setattr(provider_checks, "_get", fake_get)


def test_censys_probe_uses_http_basic_with_id_and_secret(monkeypatch) -> None:
    captured: dict[str, object] = {}
    _stub_get(monkeypatch, status=200, body='{"user":{}}', capture=captured)

    result = provider_checks.check_usability(
        "censys", {"CENSYS_API_ID": "abc", "CENSYS_API_SECRET": "def"}
    )

    assert result["status"] == "usable"
    assert captured["url"] == "https://search.censys.io/api/v2/account"
    assert captured["headers"]["Authorization"] == "Basic YWJjOmRlZg=="


def test_censys_probe_requires_both_halves_of_the_pair(monkeypatch) -> None:
    _stub_get(monkeypatch, status=200)

    result = provider_checks.check_usability("censys", {"CENSYS_API_ID": "abc"})

    assert result["status"] == "no_key"
    assert "CENSYS_API_SECRET" in result["detail"]


def test_a_wrong_endpoint_shape_is_unknown_not_a_rejected_credential(monkeypatch) -> None:
    _stub_get(
        monkeypatch,
        error=urllib.error.HTTPError("u", 404, "not found", {}, None),  # type: ignore[arg-type]
    )

    result = provider_checks.check_usability("vulncheck", {"VULNCHECK_API_KEY": "k"})

    assert result["status"] == "unknown"
    assert "endpoint shape" in result["detail"]


def test_a_rejected_credential_is_reported_as_failed(monkeypatch) -> None:
    _stub_get(
        monkeypatch,
        error=urllib.error.HTTPError("u", 401, "unauthorized", {}, None),  # type: ignore[arg-type]
    )

    result = provider_checks.check_usability("vulncheck", {"VULNCHECK_API_KEY": "k"})

    assert result["status"] == "failed"
    assert "credential rejected" in result["detail"]


def test_vulners_fails_only_on_an_explicit_error_document(monkeypatch) -> None:
    _stub_get(monkeypatch, status=200, body='{"result": "error", "data": "invalid api key"}')
    assert provider_checks.check_usability("vulners", {"VULNERS_API_KEY": "k"})["status"] == "failed"

    _stub_get(monkeypatch, status=200, body='{"result": "OK", "data": {}}')
    assert provider_checks.check_usability("vulners", {"VULNERS_API_KEY": "k"})["status"] == "usable"


def test_an_undeclared_service_reports_unknown_and_names_the_override(monkeypatch) -> None:
    _stub_get(monkeypatch, status=200)

    result = provider_checks.check_usability("attackerkb", {"ATTACKERKB_API_KEY": "k"})

    assert result["status"] == "unknown"
    assert "provider-probes.yaml" in result["detail"]


def test_runtime_override_can_declare_a_probe_without_a_code_change(monkeypatch, tmp_path) -> None:
    override = tmp_path / "provider-probes.yaml"
    override.write_text(
        "probes:\n"
        "  attackerkb:\n"
        "    url: https://api.attackerkb.com/v1/topics?size=1\n"
        "    auth: basic_token\n"
        "    key_refs: [ATTACKERKB_API_KEY]\n"
        "  shodan:\n"
        "    enabled: false\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(
        provider_checks,
        "_provider_probe_override_paths",
        lambda: (tmp_path / "missing.yaml", override),
    )
    provider_checks._load_probe_overrides(force=True)
    captured: dict[str, object] = {}
    _stub_get(monkeypatch, status=200, body='{"data":[]}', capture=captured)

    declared = provider_checks.check_usability("attackerkb", {"ATTACKERKB_API_KEY": "k"})
    assert declared["status"] == "usable"
    assert captured["url"] == "https://api.attackerkb.com/v1/topics?size=1"
    # base64("k:")
    assert captured["headers"]["Authorization"] == "Basic azo="

    # ``enabled: false`` removes the built-in probe instead of silently keeping it.
    removed = provider_checks.check_usability("shodan", {"SHODAN_API_KEY": "k"})
    assert removed["status"] == "unknown"


def test_every_declared_probe_names_a_real_provider() -> None:
    from netsec_control_plane.credential_providers import PROVIDERS

    for provider_id in provider_checks.BUILTIN_PROBES:
        assert provider_id in PROVIDERS, f"{provider_id} has a probe but is not a service"


def test_nvd_probes_without_a_key_because_it_answers_unauthenticated(monkeypatch) -> None:
    """A keyless-but-usable service must not be reported as "no key".

    NVD answers without a credential (rate-limited) and a configured key only
    raises the limit, so its probe runs either way.
    """

    captured: dict[str, object] = {}
    _stub_get(monkeypatch, status=200, body='{"vulnerabilities":[]}', capture=captured)

    result = provider_checks.check_usability("nvd", {})

    assert result["status"] == "usable"
    assert "apiKey" not in captured["headers"]

    with_key: dict[str, object] = {}
    _stub_get(monkeypatch, status=200, body='{"vulnerabilities":[]}', capture=with_key)
    assert provider_checks.check_usability("nvd", {"NVD_API_KEY": "k"})["status"] == "usable"
    assert with_key["headers"]["apiKey"] == "k"
