from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.runtime_v3_capability_results import (  # noqa: E402
    normalize_observation,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ArtifactRef,
    Observation,
)


def _observation(
    kind: str,
    payload: dict,
    *,
    capability_id: str = "fixture.tool",
    evidence_ids: tuple[str, ...] = (),
) -> Observation:
    return Observation(
        observation_id=f"obs-{kind}",
        run_id="run-r2",
        step=0,
        kind=kind,
        source_capability=capability_id,
        trust_level="capability",
        summary=f"{kind} summary",
        target="https://app.example.test/path",
        artifact_refs=(
            ArtifactRef(
                artifact_id=f"art-{kind}",
                uri=f"artifact://{kind}",
                sha256="a" * 64,
            ),
        ),
        evidence_refs=(),
        payload=payload,
    )


def test_recon_results_normalize_into_assets_and_coverage() -> None:
    dns = normalize_observation(
        _observation(
            "dns_records",
            {"host": "APP.Example.Test.", "port": 443, "addresses": ["203.0.113.7"]},
            capability_id="recon.dns.resolve",
        ),
        project_id="eng-r2",
        work_session_id="ws-r2",
        evidence_ids=("ev-dns",),
    )
    assert {(item.asset_type, item.value) for item in dns.assets} == {
        ("domain", "app.example.test"),
        ("ip", "203.0.113.7"),
    }
    assert dns.coverage[0].surface == "dns"
    assert dns.coverage[0].state == "observed"
    assert dns.evidence_ids == ("ev-dns",)
    assert dns.artifact_ids == ("art-dns_records",)
    assert not dns.unclassified

    tls = normalize_observation(
        _observation(
            "tls_certificate",
            {
                "host": "app.example.test",
                "port": 443,
                "version": "TLSv1.3",
                "dns_names": ["app.example.test", "api.example.test"],
                "certificate": {
                    "serialNumber": "AB12",
                    "subject": [[["commonName", "app.example.test"]]],
                    "issuer": [[["commonName", "Test CA"]]],
                },
            },
            capability_id="recon.tls.inspect",
        ),
        project_id="eng-r2",
    )
    assert any(item.asset_type == "service" and item.value == "tls://app.example.test:443" for item in tls.assets)
    assert any(item.asset_type == "certificate" and item.value == "AB12" for item in tls.assets)
    assert {item.value for item in tls.assets if item.asset_type == "domain"} == {
        "app.example.test",
        "api.example.test",
    }

    nmap = normalize_observation(
        _observation(
            "recon_nmap_xml",
            {
                "hosts": [
                    {
                        "addresses": [{"address": "203.0.113.7", "type": "ipv4"}],
                        "hostnames": [{"name": "app.example.test", "type": "user"}],
                        "ports": [
                            {
                                "port": 443,
                                "protocol": "tcp",
                                "state": {"state": "open"},
                                "service": {"name": "https", "product": "nginx"},
                            }
                        ],
                    }
                ]
            },
            capability_id="recon.nmap.inspect_xml",
        ),
        project_id="eng-r2",
    )
    assert any(item.value == "tcp://203.0.113.7:443" for item in nmap.assets)
    assert nmap.coverage[0].surface == "nmap"
    assert nmap.coverage[0].details["open_port_count"] == 1


def test_web_osint_and_cloud_results_preserve_redaction_boundaries() -> None:
    http = normalize_observation(
        _observation(
            "http_response",
            {
                "status": 200,
                "url": "https://app.example.test:443/login?next=1#frag",
                "body": "SECRET-BODY",
                "headers": {"Authorization": "Bearer secret-token"},
                "cookie_names": ["session", "csrf"],
            },
            capability_id="web.http.request",
        ),
        project_id="eng-r2",
    )
    assert any(item.asset_type == "url" and item.value == "https://app.example.test/login?next=1" for item in http.assets)
    dumped = http.model_dump(mode="json")
    assert "SECRET-BODY" not in str(dumped)
    assert "secret-token" not in str(dumped)
    assert http.coverage[0].surface == "http"
    assert http.coverage[0].details["http_status"] == 200

    osint = normalize_observation(
        _observation(
            "osint_entities",
            {
                "urls": ["https://App.Example.Test/report?id=1#frag"],
                "domains": ["app.example.test", "APP.EXAMPLE.TEST"],
                "emails": ["analyst@example.test"],
                "cves": ["cve-2024-12345"],
                "sha256": ["A" * 64],
            },
            capability_id="osint.entity.extract",
        ),
        project_id="eng-r2",
    )
    asset_types = {item.asset_type for item in osint.assets}
    assert {"url", "domain", "email", "cve", "hash"} <= asset_types
    assert any(item.value == "CVE-2024-12345" for item in osint.assets)

    iam = normalize_observation(
        _observation(
            "iam_policy",
            {
                "statements": [
                    {
                        "sid": "Wild",
                        "effect": "Allow",
                        "actions": ["*"],
                        "resources": ["*"],
                        "wildcard_action": True,
                        "wildcard_resource": True,
                    }
                ]
            },
            capability_id="cloud.iam.analyze",
        ),
        project_id="eng-r2",
    )
    assert any(item.signal_type == "iam_wildcard_statement" for item in iam.signals)
    assert iam.signals[0].details["wildcard_action"] is True
    assert iam.coverage[0].surface == "cloud_iam"


def test_capability_result_provenance_is_explicit_and_bounded() -> None:
    observation = _observation(
        "dns_records",
        {
            "host": "app.example.test",
            "addresses": ["203.0.113.7"],
            "capability_provider": "python_runtime",
            "capability_version": "2.1",
            "duration_ms": 17,
        },
        capability_id="recon.dns.resolve",
    ).model_copy(
        update={
            "target": (
                "https://user:secret@app.example.test/path"
                "?token=secret#fragment"
            )
        }
    )
    result = normalize_observation(
        observation,
        project_id="eng-r2",
        action_id="action-7",
        duration_ms=145,
        environment_id="kali-full",
        environment_kind="local_vm",
    )
    assert result.provider == "python_runtime"
    assert result.capability_version == "2.1"
    assert result.target == "https://app.example.test/path"
    assert "secret" not in str(result.model_dump(mode="json"))
    assert result.action_id == "action-7"
    assert result.duration_ms == 145
    assert result.environment_id == "kali-full"
    assert result.environment_kind == "local_vm"
    assert result.redaction_state == "structured_bounded"

    fallback = normalize_observation(
        _observation(
            "dns_records",
            {
                "host": "app.example.test",
                "provider_attempts": [
                    {"provider": "native_process", "status": "timeout"},
                    {"provider": "python_runtime", "status": "ok"},
                ],
                "duration_ms": 23,
            },
            capability_id="recon.dns.resolve",
        )
    )
    assert fallback.provider == "python_runtime"
    assert fallback.duration_ms == 23


def test_crypto_results_keep_structured_conclusions_without_secret_values() -> None:
    rsa = normalize_observation(
        _observation(
            "crypto_rsa_analysis",
            {
                "modulus_bits": 2048,
                "modulus_hex": "0xSECRET_MODULUS",
                "valid_rsa_candidate": True,
                "two_prime_semiprime": True,
                "public_exponent_invertible": True,
                "factorization_attempt": {
                    "method": "fermat",
                    "completed": True,
                },
                "factors": [
                    {"value": "SECRET_PRIME_P", "multiplicity": 1},
                    {"value": "SECRET_PRIME_Q", "multiplicity": 1},
                ],
                "unresolved_factors": ["SECRET_UNRESOLVED"],
                "phi": "SECRET_PHI",
                "private_exponent_d": "SECRET_PRIVATE_KEY",
                "checks": {
                    "modulus_greater_than_one": True,
                    "modulus_odd": True,
                    "modulus_probable_prime": False,
                    "public_exponent": {
                        "odd": True,
                        "greater_than_one": True,
                        "gcd_with_modulus_is_one": True,
                        "bit_length": 17,
                    },
                },
            },
            capability_id="crypto.rsa.inspect",
        ),
        project_id="eng-r2",
    )
    assert rsa.assets == ()
    assert rsa.coverage[0].surface == "crypto_rsa"
    rsa_signal = rsa.signals[0]
    assert rsa_signal.signal_type == "rsa_analysis"
    assert rsa_signal.details["modulus_bits"] == 2048
    assert rsa_signal.details["valid_rsa_candidate"] is True
    assert rsa_signal.details["factor_count"] == 2
    assert rsa_signal.details["unresolved_factor_count"] == 1
    assert rsa_signal.details["factorization_method"] == "fermat"
    assert rsa_signal.details["factorization_completed"] is True
    assert rsa_signal.details["checks"]["public_exponent_bits"] == 17
    dumped = str(rsa.model_dump(mode="json"))
    for secret in (
        "SECRET_MODULUS",
        "SECRET_PRIME_P",
        "SECRET_PRIME_Q",
        "SECRET_UNRESOLVED",
        "SECRET_PHI",
        "SECRET_PRIVATE_KEY",
    ):
        assert secret not in dumped

    number_theory = normalize_observation(
        _observation(
            "number_theory_result",
            {
                "operation": "factor",
                "values": [123456789012345],
                "result": [3, 3607, 3803, 987654321],
            },
            capability_id="crypto.number_theory",
        ),
        project_id="eng-r2",
    )
    nt_signal = number_theory.signals[0]
    assert nt_signal.signal_type == "number_theory_result"
    assert nt_signal.details["operation"] == "factor"
    assert nt_signal.details["result_kind"] == "integer_list"
    assert nt_signal.details["result_count"] == 4
    assert "987654321" not in str(number_theory.model_dump(mode="json"))


def test_ctf_binary_and_unknown_results_remain_truthful() -> None:
    flag = normalize_observation(
        _observation(
            "flag_candidates",
            {
                "candidates": [
                    {"value": "FLAG{not_verified}", "offset": 3, "pattern": "..."}
                ]
            },
            capability_id="ctf.flag.scan",
        ),
        project_id="eng-r2",
    )
    assert flag.delivery is not None
    assert flag.delivery.kind == "flag_candidate"
    assert flag.delivery.status == "unverified"
    assert flag.delivery.answer_present is True
    assert flag.delivery.answer == ""
    assert flag.signals[0].details["verified"] is False
    assert "FLAG{not_verified}" not in str(flag.model_dump(mode="json"))
    assert "..." not in str(flag.model_dump(mode="json"))
    assert len(flag.signals[0].details["value_sha256"]) == 64

    evaluator = normalize_observation(
        _observation(
            "evaluator",
            {"accepted": True, "submission_id": "sub-1", "score": 1.0},
            capability_id="evaluator",
        ),
        project_id="eng-r2",
    )
    assert evaluator.delivery is not None
    assert evaluator.delivery.status == "accepted"
    assert evaluator.delivery.submission_id == "sub-1"

    binary = normalize_observation(
        _observation(
            "binary_summary",
            {
                "format": "ELF",
                "size": 4096,
                "entropy": 6.1,
                "sha256": "b" * 64,
                "strings": ["SECRET-LITERAL"],
            },
            capability_id="binary.inspect",
        ),
        project_id="eng-r2",
    )
    assert binary.unclassified is False
    assert binary.coverage[0].surface == "binary"
    assert binary.signals[0].details["format"] == "ELF"
    assert "SECRET-LITERAL" not in str(binary.model_dump(mode="json"))

    unknown = normalize_observation(
        _observation("mystery_kind", {"anything": "SECRET"}, capability_id="x"),
        project_id="eng-r2",
    )
    assert unknown.unclassified is True
    assert unknown.assets == ()
    assert unknown.coverage == ()
    assert unknown.evidence_ids == ()
    assert unknown.artifact_ids == ("art-mystery_kind",)
