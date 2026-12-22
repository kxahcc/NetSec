"""Domain-owned dispatch for normalized capability observations."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from netsec_runtime_v3_contracts import (
    CapabilityAsset,
    CapabilityCoverage,
    CapabilityDelivery,
    CapabilityRelation,
    CapabilitySignal,
    Observation,
)
from netsec_web_intel_service import (
    normalize_osint_registry_result,
    normalize_osint_result,
    normalize_recon_registry_relations,
    normalize_recon_registry_result,
    normalize_recon_relations,
    normalize_recon_result,
    normalize_web_relations,
    normalize_web_result,
    normalize_web_rpc_result,
    normalize_web_transport_result,
)

from .runtime_v3_capability_results_crypto import _normalize_crypto
from .runtime_v3_capability_results_ctf import _normalize_ctf
from .runtime_v3_capability_results_cloud_supply import _normalize_cloud_supply
from .runtime_v3_capability_results_protocols import _normalize_protocol
from .runtime_v3_capability_results_security import (
    _normalize_host_cloud,
    _normalize_technical,
)
from .runtime_v3_capability_results_source import _normalize_source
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
_RECON_REGISTRY_KINDS = frozenset({"recon_rdap_record", "recon_asn_record"})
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
_WEB_TRANSPORT_KINDS = frozenset(
    {"api_websocket_transcript", "api_grpc_health", "api_grpc_response"}
)
_OSINT_KINDS = frozenset({"osint_entities", "osint_source_profile", "osint_correlation"})
_OSINT_REGISTRY_KINDS = frozenset({"osint_source_registry"})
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
_CLOUD_SUPPLY_CHAIN_KINDS = frozenset(
    {
        "cloud_inventory",
        "cloud_cli",
        "cloud_exposure_graph",
        "cloud_iam_relationships",
        "supply_chain_entities",
        "supply_chain_relations",
        "supply_chain_build_provenance",
    }
)
_HOST_PROTOCOL_KINDS = frozenset(
    {
        "ad_ldap_query",
        "ad_smb_negotiate",
        "ad_kerberos_preflight",
        "ad_winrm_identify",
    }
)
_CRYPTO_KINDS = frozenset(
    {
        "crypto_rsa_analysis",
        "number_theory_result",
        "crypto_number_theory",
        "crypto_hash_analysis",
        "crypto_classical_analysis",
        "crypto_xor_analysis",
        "crypto_z3_result",
        "crypto_sage_factorization",
    }
)
_CTF_KINDS = frozenset({"flag_candidates", "evaluator", "evaluator_submission"})
_SOURCE_KINDS = frozenset({"source_graph", "source_index", "source_search"})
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
    "adversarial_", "process", "shell_result", "python_result", "quickjs_result", "source_file", "workspace", "container_",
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
def dispatch_capability_result(
    kind: str,
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[
    list[CapabilityAsset],
    list[CapabilityCoverage],
    list[CapabilitySignal],
    list[CapabilityRelation],
    CapabilityDelivery | None,
    bool,
]:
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
    elif kind in _RECON_REGISTRY_KINDS:
        assets, coverage, signals = normalize_recon_registry_result(
            kind,
            payload,
            observation,
        )
        relations = normalize_recon_registry_relations(kind, payload, observation)
        handled = True
    elif kind in _WEB_API_KINDS:
        assets, coverage, signals = normalize_web_result(kind, payload, observation)
        relations = normalize_web_relations(kind, payload, observation)
        handled = True
    elif kind in _WEB_TRANSPORT_KINDS:
        if kind == "api_grpc_response":
            assets, coverage, signals = normalize_web_rpc_result(
                kind,
                payload,
                observation,
            )
        else:
            assets, coverage, signals = normalize_web_transport_result(
                kind,
                payload,
                observation,
            )
        handled = True
    elif kind in _OSINT_KINDS:
        assets, coverage, signals = normalize_osint_result(kind, payload, observation)
        handled = True
    elif kind in _OSINT_REGISTRY_KINDS:
        assets, coverage, signals = normalize_osint_registry_result(payload, observation)
        handled = True
    elif kind in _CLOUD_SUPPLY_CHAIN_KINDS:
        assets, coverage, signals, relations = _normalize_cloud_supply(
            kind,
            payload,
            observation,
        )
        handled = True
    elif kind in _HOST_CLOUD_KINDS:
        assets, coverage, signals, relations = _normalize_host_cloud(kind, payload, observation)
        handled = True
    elif kind in _HOST_PROTOCOL_KINDS:
        assets, coverage, signals = _normalize_protocol(kind, payload, observation)
        handled = True
    elif kind in _SOURCE_KINDS:
        assets, coverage, signals, relations = _normalize_source(kind, payload, observation)
        handled = True
    elif kind in _CTF_KINDS:
        assets, coverage, signals, delivery = _normalize_ctf(kind, payload, observation)
        handled = True
    elif kind in _CRYPTO_KINDS:
        assets, coverage, signals = _normalize_crypto(kind, payload, observation)
        handled = True
    elif kind.startswith(_TECHNICAL_PREFIXES) or kind in _TECHNICAL_KINDS:
        assets, coverage, signals, relations = _normalize_technical(kind, payload, observation)
        handled = True
    return assets, coverage, signals, relations, delivery, handled
__all__ = ["dispatch_capability_result"]
