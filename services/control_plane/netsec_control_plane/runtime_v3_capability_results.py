"""Entrypoint for structured capability-result normalization."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime

from netsec_runtime_v3_contracts import (
    CapabilityAsset, CapabilityCoverage, CapabilityDelivery, CapabilityRelation,
    CapabilitySignal, NormalizedCapabilityResult, Observation,
)
from netsec_web_intel_service import (
    normalize_osint_result, normalize_recon_relations, normalize_recon_result,
    normalize_web_relations, normalize_web_result,
    provenance_target as _provenance_target,
)
from .runtime_v3_capability_results_ctf import _normalize_ctf
from .runtime_v3_capability_results_crypto import _normalize_crypto
from .runtime_v3_capability_results_security import _normalize_host_cloud, _normalize_technical
from .runtime_v3_product_base import utc_now
from .runtime_v3_product_utils import stable_id


_RECON_KINDS = frozenset(
    {
        "dns_records",
        "dns_reverse",
        "network_expansion",
        "tls_certificate",
        "tcp_probe",
        "recon_nmap_xml",
    }
)
_WEB_API_KINDS = frozenset(
    {
        "http_response",
        "osint_http_response",
        "browser",
        "web_session",
        "api_schema",
        "api_graphql_schema",
        "api_asyncapi",
        "api_grpc_proto",
        "api_openapi_diff",
    }
)
_OSINT_KINDS = frozenset({"osint_entities", "osint_source_profile", "osint_correlation"})
_HOST_CLOUD_KINDS = frozenset(
    {
        "ad_identities",
        "ad_ldif_directory",
        "host_linux_baseline",
        "iam_policy",
        "k8s_manifests",
        "cloud_terraform",
    }
)
_TECHNICAL_PREFIXES = (
    "crypto_",
    "number_theory",
    "binary_",
    "pwn_",
    "rop_",
    "forensics_",
    "patch_",
    "repair_",
    "project_build",
    "dependency_lock",
    "mobile_apk",
    "archive_listing",
    "supply_chain_",
    "vuln_",
)
_TECHNICAL_KINDS = frozenset(
    {
        "crypto_result",
        "number_theory_result",
        "crypto_rsa_analysis",
        "pwn_elf_core",
        "pwn_pattern",
        "rop_gadgets",
        "forensics_summary",
        "patch_diff",
    }
)
_CRYPTO_KINDS = frozenset({"crypto_rsa_analysis", "number_theory_result", "crypto_number_theory"})
_CTF_KINDS = frozenset({"flag_candidates", "evaluator", "evaluator_submission"})


def normalize_observation(
    observation: Observation,
    *,
    project_id: str = "",
    work_session_id: str = "",
    evidence_ids: Sequence[str] = (),
    action_id: str = "",
    duration_ms: int | None = None,
    environment_id: str = "",
    environment_kind: str = "",
) -> NormalizedCapabilityResult:
    """Convert one Runtime V3 observation into a provenance-preserving result."""

    kind = str(observation.kind or "capability_result")
    payload = dict(observation.payload or {})
    assets: list[CapabilityAsset] = []
    coverage: list[CapabilityCoverage] = []
    signals: list[CapabilitySignal] = []
    relations: list[CapabilityRelation] = []
    delivery: CapabilityDelivery | None = None
    handled = False
    if kind in _RECON_KINDS:
        assets, coverage, signals = normalize_recon_result(kind, payload, observation)
        relations = normalize_recon_relations(kind, payload, observation)
        handled = True
    elif kind in _WEB_API_KINDS:
        assets, coverage, signals = normalize_web_result(kind, payload, observation)
        relations = normalize_web_relations(kind, payload, observation)
        handled = True
    elif kind in _OSINT_KINDS:
        assets, coverage, signals = normalize_osint_result(kind, payload, observation)
        handled = True
    elif kind in _HOST_CLOUD_KINDS:
        assets, coverage, signals = _normalize_host_cloud(kind, payload, observation)
        handled = True
    elif kind in _CTF_KINDS:
        assets, coverage, signals, delivery = _normalize_ctf(kind, payload, observation)
        handled = True
    elif kind in _CRYPTO_KINDS:
        assets, coverage, signals = _normalize_crypto(
            kind,
            payload,
            observation,
        )
        handled = True
    elif kind.startswith(_TECHNICAL_PREFIXES) or kind in _TECHNICAL_KINDS:
        assets, coverage, signals = _normalize_technical(kind, payload, observation)
        handled = True

    merged_evidence = tuple(
        dict.fromkeys(
            (
                *[str(item) for item in evidence_ids if str(item)],
                *[
                    item.evidence_id
                    for item in observation.evidence_refs
                    if item.evidence_id
                ],
            )
        )
    )
    artifact_ids = tuple(
        dict.fromkeys(
            item.artifact_id for item in observation.artifact_refs if item.artifact_id
        )
    )
    provider = str(payload.get("capability_provider") or "").strip()
    if not provider:
        attempts = payload.get("provider_attempts")
        if isinstance(attempts, (list, tuple)):
            for attempt in reversed(attempts):
                if isinstance(attempt, Mapping) and str(
                    attempt.get("provider") or ""
                ).strip():
                    provider = str(attempt["provider"]).strip()
                    break
    capability_version = str(payload.get("capability_version") or "").strip()
    if duration_ms is None:
        raw_duration = payload.get("duration_ms")
        if isinstance(raw_duration, (int, float)) and not isinstance(
            raw_duration, bool
        ):
            duration_ms = max(0, int(raw_duration))
    elif duration_ms < 0:
        duration_ms = 0
    observed_at: datetime = observation.observed_at or utc_now()
    return NormalizedCapabilityResult(
        result_id=stable_id(
            "cres",
            [
                observation.run_id,
                observation.observation_id,
                kind,
                observation.source_capability,
            ],
        ),
        project_id=project_id,
        work_session_id=work_session_id,
        run_id=observation.run_id,
        observation_id=observation.observation_id,
        capability_id=observation.source_capability,
        result_kind=kind,
        target=_provenance_target(observation.target),
        status=observation.status,
        trust_level=observation.trust_level,
        provider=provider[:160],
        capability_version=capability_version[:80],
        action_id=str(action_id or "")[:200],
        duration_ms=duration_ms,
        environment_id=str(environment_id or "")[:200],
        environment_kind=str(environment_kind or "")[:80],
        redaction_state="structured_bounded",
        observed_at=observed_at,
        assets=tuple(assets),
        coverage=tuple(coverage),
        signals=tuple(signals),
        relations=tuple(relations),
        delivery=delivery,
        evidence_ids=merged_evidence,
        artifact_ids=artifact_ids,
        truncated=bool(
            payload.get("truncated")
            or payload.get("resource_truncated")
            or payload.get("scripts_truncated")
        ),
        unclassified=not handled,
    )
