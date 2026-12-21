"""Typed perspective, coverage-blueprint and template registry for V4.1."""

from __future__ import annotations

from dataclasses import dataclass

from .runtime_v3_assessment_models import (
    CoverageBlueprintDefinition,
    CoverageDimensionDefinition,
    WorkItemOrigin,
    assert_workflow_free,
)
from .runtime_v3_product_models import WorkSessionDeliveryContract


@dataclass(frozen=True)
class PerspectiveDefinition:
    perspective_id: str
    display_name_key: str
    description_key: str
    required_packs: tuple[str, ...] = ()
    optional_packs: tuple[str, ...] = ()
    required_capability_ids: tuple[str, ...] = ()
    required_mcp_connector_ids: tuple[str, ...] = ()
    required_skill_ids: tuple[str, ...] = ()
    required_knowledge_collection_ids: tuple[str, ...] = ()
    missing_capabilities: tuple[str, ...] = ()
    missing_providers: tuple[str, ...] = ()
    coverage_blueprint_id: str = ""
    static_blocked_reason_key: str = ""
    v41_active: bool = False


@dataclass(frozen=True)
class AssessmentTemplateDefinition:
    template_id: str
    title_key: str
    description_key: str
    perspective_ids: tuple[str, ...]
    default_assessment_focus: tuple[str, ...]
    coverage_blueprint_refs: tuple[str, ...]
    suggested_preset_ids: tuple[str, ...] = ()
    suggested_agent_profile_ids: tuple[str, ...] = ()
    suggested_capability_packs: tuple[str, ...] = ()
    default_delivery_contract: WorkSessionDeliveryContract | None = None
    default_environment_profile: str = ""
    required_capability_ids: tuple[str, ...] = ()
    required_provider_kinds: tuple[str, ...] = ()
    required_mcp_connector_ids: tuple[str, ...] = ()
    required_skill_ids: tuple[str, ...] = ()
    required_knowledge_collection_ids: tuple[str, ...] = ()
    static_blocked_reason_key: str = ""


_ATTACK_SURFACE_BLUEPRINT = CoverageBlueprintDefinition(
    blueprint_id="attack_surface.v1",
    perspective_id="attack_surface",
    title_key="assessment.blueprint.attackSurface.title",
    description_key="assessment.blueprint.attackSurface.description",
    dimensions=(
        CoverageDimensionDefinition(
            dimension_id="dns_resolution",
            label_key="assessment.blueprint.attackSurface.dimensions.dns",
            coverage_surfaces=("dns",),
            result_kinds=("dns_records",),
            evidence_standard_key="assessment.blueprint.standard.explicitDnsRecord",
        ),
        CoverageDimensionDefinition(
            dimension_id="reverse_dns",
            label_key="assessment.blueprint.attackSurface.dimensions.reverseDns",
            coverage_surfaces=("reverse_dns",),
            result_kinds=("dns_reverse",),
            evidence_standard_key="assessment.blueprint.standard.explicitReverseDns",
        ),
        CoverageDimensionDefinition(
            dimension_id="tcp_services",
            label_key="assessment.blueprint.attackSurface.dimensions.tcpServices",
            coverage_surfaces=("tcp", "nmap"),
            result_kinds=("tcp_probe", "recon_nmap_xml"),
            evidence_standard_key="assessment.blueprint.standard.explicitServiceObservation",
        ),
        CoverageDimensionDefinition(
            dimension_id="network_expansion",
            label_key="assessment.blueprint.attackSurface.dimensions.networkExpansion",
            coverage_surfaces=("network_expansion",),
            result_kinds=("network_expansion",),
            required=False,
            evidence_standard_key="assessment.blueprint.standard.explicitNetworkExpansion",
        ),
        CoverageDimensionDefinition(
            dimension_id="tls_certificate",
            label_key="assessment.blueprint.attackSurface.dimensions.tlsCertificate",
            coverage_surfaces=("tls",),
            result_kinds=("tls_certificate",),
            evidence_standard_key="assessment.blueprint.standard.explicitTlsObservation",
        ),
        CoverageDimensionDefinition(
            dimension_id="http_endpoint",
            label_key="assessment.blueprint.attackSurface.dimensions.httpEndpoint",
            coverage_surfaces=("http",),
            result_kinds=("http_response", "osint_http_response"),
            evidence_standard_key="assessment.blueprint.standard.explicitHttpObservation",
        ),
        CoverageDimensionDefinition(
            dimension_id="browser_surface",
            label_key="assessment.blueprint.attackSurface.dimensions.browserSurface",
            coverage_surfaces=("browser", "browser_auth"),
            result_kinds=("browser", "web_session"),
            required=False,
            evidence_standard_key="assessment.blueprint.standard.explicitBrowserObservation",
        ),
        CoverageDimensionDefinition(
            dimension_id="api_contract",
            label_key="assessment.blueprint.attackSurface.dimensions.apiContract",
            coverage_surfaces=("api_schema", "api_contract"),
            result_kinds=(
                "api_schema",
                "api_graphql_schema",
                "api_asyncapi",
                "api_grpc_proto",
                "api_openapi_diff",
                "api_websocket_transcript",
                "api_grpc_health",
                "api_grpc_response",
            ),
            required=False,
            evidence_standard_key="assessment.blueprint.standard.explicitApiObservation",
        ),
        CoverageDimensionDefinition(
            dimension_id="registry_intelligence",
            label_key="assessment.blueprint.attackSurface.dimensions.registryIntel",
            coverage_surfaces=("rdap", "asn_registry"),
            result_kinds=("recon_rdap_record", "recon_asn_record"),
            required=False,
            evidence_standard_key="assessment.blueprint.standard.explicitRegistryObservation",
        ),
        CoverageDimensionDefinition(
            dimension_id="osint_surface",
            label_key="assessment.blueprint.attackSurface.dimensions.osint",
            coverage_surfaces=("osint_entities", "osint_source", "osint_correlation", "osint_source_registry"),
            result_kinds=("osint_entities", "osint_source_profile", "osint_correlation", "osint_source_registry"),
            required=False,
            evidence_standard_key="assessment.blueprint.standard.explicitOsintObservation",
        ),
    ),
)

_CLOUD_BLUEPRINT = CoverageBlueprintDefinition(
    blueprint_id="cloud.v1",
    perspective_id="cloud",
    title_key="assessment.blueprint.cloud.title",
    description_key="assessment.blueprint.cloud.description",
    dimensions=(
        CoverageDimensionDefinition(
            dimension_id="cloud_inventory",
            label_key="assessment.blueprint.cloud.dimensions.inventory",
            coverage_surfaces=("cloud_inventory",),
            result_kinds=("cloud_inventory",),
            evidence_standard_key="assessment.blueprint.standard.explicitCloudInventory",
        ),
        CoverageDimensionDefinition(
            dimension_id="iam_relationships",
            label_key="assessment.blueprint.cloud.dimensions.iam",
            coverage_surfaces=("cloud_iam_relationships", "cloud_iam"),
            result_kinds=("cloud_iam_relationships", "iam_policy"),
            evidence_standard_key="assessment.blueprint.standard.explicitIamRelationship",
        ),
        CoverageDimensionDefinition(
            dimension_id="cloud_iac",
            label_key="assessment.blueprint.cloud.dimensions.iac",
            coverage_surfaces=("cloud_iac",),
            result_kinds=("cloud_terraform",),
            required=False,
            evidence_standard_key="assessment.blueprint.standard.explicitCloudIac",
        ),
        CoverageDimensionDefinition(
            dimension_id="cloud_exposure",
            label_key="assessment.blueprint.cloud.dimensions.exposure",
            coverage_surfaces=("cloud_exposure",),
            result_kinds=("cloud_exposure_graph",),
            evidence_standard_key="assessment.blueprint.standard.explicitCloudExposure",
        ),
        CoverageDimensionDefinition(
            dimension_id="cloud_cli",
            label_key="assessment.blueprint.cloud.dimensions.cli",
            coverage_surfaces=("cloud_cli",),
            result_kinds=("cloud_cli",),
            required=False,
            evidence_standard_key="assessment.blueprint.standard.explicitCloudCli",
        ),
        CoverageDimensionDefinition(
            dimension_id="cloud_kubernetes",
            label_key="assessment.blueprint.cloud.dimensions.kubernetes",
            coverage_surfaces=("cloud_kubernetes",),
            result_kinds=("k8s_manifests",),
            required=False,
            evidence_standard_key="assessment.blueprint.standard.explicitKubernetes",
        ),
    ),
)

_SUPPLY_CHAIN_BLUEPRINT = CoverageBlueprintDefinition(
    blueprint_id="supply_chain.v1",
    perspective_id="supply_chain",
    title_key="assessment.blueprint.supplyChain.title",
    description_key="assessment.blueprint.supplyChain.description",
    dimensions=(
        CoverageDimensionDefinition(
            dimension_id="supply_chain_entities",
            label_key="assessment.blueprint.supplyChain.dimensions.entities",
            coverage_surfaces=("supply_chain_entities",),
            result_kinds=("supply_chain_entities",),
            evidence_standard_key="assessment.blueprint.standard.explicitSupplyChainEntity",
        ),
        CoverageDimensionDefinition(
            dimension_id="supply_chain_relations",
            label_key="assessment.blueprint.supplyChain.dimensions.relations",
            coverage_surfaces=("supply_chain_relations",),
            result_kinds=("supply_chain_relations",),
            evidence_standard_key="assessment.blueprint.standard.explicitSupplyChainRelation",
        ),
        CoverageDimensionDefinition(
            dimension_id="supply_chain_provenance",
            label_key="assessment.blueprint.supplyChain.dimensions.provenance",
            coverage_surfaces=("supply_chain_build_provenance",),
            result_kinds=("supply_chain_build_provenance",),
            required=False,
            evidence_standard_key="assessment.blueprint.standard.explicitBuildProvenance",
        ),
    ),
)

_HOST_AD_BLUEPRINT = CoverageBlueprintDefinition(
    blueprint_id="host_ad.v1",
    perspective_id="host_ad",
    title_key="assessment.blueprint.hostAd.title",
    description_key="assessment.blueprint.hostAd.description",
    dimensions=(
        CoverageDimensionDefinition(
            dimension_id="host_baseline",
            label_key="assessment.blueprint.hostAd.dimensions.baseline",
            coverage_surfaces=("host_baseline",),
            result_kinds=("host_linux_baseline",),
            evidence_standard_key="assessment.blueprint.standard.explicitHostBaseline",
        ),
        CoverageDimensionDefinition(
            dimension_id="directory_identities",
            label_key="assessment.blueprint.hostAd.dimensions.identities",
            coverage_surfaces=("ad_identity", "ad_ldif"),
            result_kinds=("ad_identities", "ad_ldif_directory"),
            evidence_standard_key="assessment.blueprint.standard.explicitDirectoryIdentity",
        ),
        CoverageDimensionDefinition(
            dimension_id="directory_protocols",
            label_key="assessment.blueprint.hostAd.dimensions.protocols",
            coverage_surfaces=("ad_ldap", "smb", "kerberos", "winrm"),
            result_kinds=("ad_ldap_query", "ad_smb_negotiate", "ad_kerberos_preflight", "ad_winrm_identify"),
            required=False,
            evidence_standard_key="assessment.blueprint.standard.explicitDirectoryProtocol",
        ),
        CoverageDimensionDefinition(
            dimension_id="host_process",
            label_key="assessment.blueprint.hostAd.dimensions.process",
            coverage_surfaces=("process",),
            result_kinds=("process", "process_result"),
            required=False,
            evidence_standard_key="assessment.blueprint.standard.explicitHostProcess",
        ),
    ),
)

_SOURCE_CODE_BLUEPRINT = CoverageBlueprintDefinition(
    blueprint_id="source_code.v1",
    perspective_id="source_code",
    title_key="assessment.blueprint.sourceCode.title",
    description_key="assessment.blueprint.sourceCode.description",
    dimensions=(
        CoverageDimensionDefinition(
            dimension_id="source_inventory",
            label_key="assessment.blueprint.sourceCode.dimensions.inventory",
            coverage_surfaces=("source_inventory",),
            result_kinds=("source_index",),
            evidence_standard_key="assessment.blueprint.standard.explicitSourceInventory",
        ),
        CoverageDimensionDefinition(
            dimension_id="source_graph",
            label_key="assessment.blueprint.sourceCode.dimensions.graph",
            coverage_surfaces=("source_graph",),
            result_kinds=("source_graph",),
            evidence_standard_key="assessment.blueprint.standard.explicitSourceGraph",
        ),
        CoverageDimensionDefinition(
            dimension_id="source_search",
            label_key="assessment.blueprint.sourceCode.dimensions.search",
            coverage_surfaces=("source_search",),
            result_kinds=("source_search",),
            required=False,
            evidence_standard_key="assessment.blueprint.standard.explicitSourceSearch",
        ),
        CoverageDimensionDefinition(
            dimension_id="source_changes",
            label_key="assessment.blueprint.sourceCode.dimensions.changes",
            coverage_surfaces=("repair",),
            result_kinds=("patch_diff", "workspace_patch"),
            required=False,
            evidence_standard_key="assessment.blueprint.standard.explicitSourceChange",
        ),
        CoverageDimensionDefinition(
            dimension_id="repair_verification",
            label_key="assessment.blueprint.sourceCode.dimensions.verification",
            coverage_surfaces=("repair",),
            result_kinds=("repair_test", "repair_junit_evidence"),
            required=False,
            evidence_standard_key="assessment.blueprint.standard.explicitRepairVerification",
        ),
    ),
)


COVERAGE_BLUEPRINTS: dict[str, CoverageBlueprintDefinition] = {
    _ATTACK_SURFACE_BLUEPRINT.blueprint_id: _ATTACK_SURFACE_BLUEPRINT,
    _CLOUD_BLUEPRINT.blueprint_id: _CLOUD_BLUEPRINT,
    _SUPPLY_CHAIN_BLUEPRINT.blueprint_id: _SUPPLY_CHAIN_BLUEPRINT,
    _HOST_AD_BLUEPRINT.blueprint_id: _HOST_AD_BLUEPRINT,
    _SOURCE_CODE_BLUEPRINT.blueprint_id: _SOURCE_CODE_BLUEPRINT,
}


PERSPECTIVES: dict[str, PerspectiveDefinition] = {
    "attack_surface": PerspectiveDefinition(
        perspective_id="attack_surface",
        display_name_key="assessment.perspective.attackSurface",
        description_key="assessment.perspective.attackSurface.description",
        required_packs=("recon", "web-api"),
        optional_packs=("recon-results", "api-schema", "api-graphql", "api-contract", "osint"),
        required_capability_ids=(
            "recon.dns.resolve",
            "recon.http.probe",
            "recon.tcp.probe",
            "recon.tls.inspect",
            "web.http.request",
        ),
        coverage_blueprint_id="attack_surface.v1",
        v41_active=True,
    ),
    "cloud": PerspectiveDefinition(
        perspective_id="cloud",
        display_name_key="assessment.perspective.cloud",
        description_key="assessment.perspective.cloud.description",
        required_packs=("cloud",),
        required_capability_ids=(
            "cloud.readonly.inventory",
            "cloud.iam.relationship.analyze",
            "cloud.exposure.graph",
        ),
        coverage_blueprint_id="cloud.v1",
        v41_active=True,
    ),
    "supply_chain": PerspectiveDefinition(
        perspective_id="supply_chain",
        display_name_key="assessment.perspective.supplyChain",
        description_key="assessment.perspective.supplyChain.description",
        required_packs=("supply-chain",),
        required_capability_ids=(
            "supply_chain.entity.project",
            "supply_chain.relation.dependsOn",
            "supply_chain.build.provenance",
        ),
        coverage_blueprint_id="supply_chain.v1",
        v41_active=True,
    ),
    "host_ad": PerspectiveDefinition(
        perspective_id="host_ad",
        display_name_key="assessment.perspective.hostAd",
        description_key="assessment.perspective.hostAd.description",
        required_packs=("host-ad", "host-baseline", "host-ad-deep", "host-ad-ldif"),
        required_capability_ids=(
            "ad.identity.analyze",
            "ad.ldap.ldif.inspect",
            "host.linux.config.inspect",
        ),
        coverage_blueprint_id="host_ad.v1",
        v41_active=True,
    ),
    "source_code": PerspectiveDefinition(
        perspective_id="source_code",
        display_name_key="assessment.perspective.sourceCode",
        description_key="assessment.perspective.sourceCode.description",
        required_packs=("whitebox-sourcegraph", "vulnerability-discovery"),
        required_capability_ids=(
            "discovery.source.index",
            "discovery.source.graph",
            "discovery.patch.diff",
        ),
        coverage_blueprint_id="source_code.v1",
        v41_active=True,
    ),
}


_ATTACK_DELIVERY = WorkSessionDeliveryContract(
    task_type="recon",
    verification_mode="report",
    preset_id="assessment",
    continuity_mode="single_run",
    capability_packs=("recon", "recon-results", "web-api"),
)

_SOURCE_CODE_DELIVERY = WorkSessionDeliveryContract(
    task_type="whitebox",
    verification_mode="report",
    preset_id="assessment",
    continuity_mode="single_run",
    capability_packs=(
        "whitebox-sourcegraph",
        "vulnerability-discovery",
        "exec-whitebox",
        "repair",
    ),
)

_HOST_AD_DELIVERY = WorkSessionDeliveryContract(
    task_type="host",
    verification_mode="report",
    preset_id="assessment",
    continuity_mode="single_run",
    capability_packs=("host-ad", "host-ad-deep", "host-ad-ldif", "host-baseline"),
)

_SOURCE_CODE_DELIVERY = WorkSessionDeliveryContract(
    task_type="whitebox",
    verification_mode="report",
    preset_id="assessment",
    continuity_mode="single_run",
    capability_packs=(
        "whitebox-sourcegraph",
        "vulnerability-discovery",
        "exec-whitebox",
        "repair",
    ),
)

_HOST_AD_DELIVERY = WorkSessionDeliveryContract(
    task_type="host",
    verification_mode="report",
    preset_id="assessment",
    continuity_mode="single_run",
    capability_packs=("host-ad", "host-ad-deep", "host-ad-ldif", "host-baseline"),
)


ASSESSMENT_TEMPLATES: dict[str, AssessmentTemplateDefinition] = {
    "attack_surface_baseline": AssessmentTemplateDefinition(
        template_id="attack_surface_baseline",
        title_key="assessment.template.attackSurfaceBaseline.title",
        description_key="assessment.template.attackSurfaceBaseline.description",
        perspective_ids=("attack_surface",),
        default_assessment_focus=("attack_surface",),
        coverage_blueprint_refs=("attack_surface.v1",),
        suggested_preset_ids=("assessment",),
        suggested_agent_profile_ids=("runtime-v3-recon-agent",),
        suggested_capability_packs=("recon", "recon-results", "web-api"),
        default_delivery_contract=_ATTACK_DELIVERY,
        required_capability_ids=PERSPECTIVES["attack_surface"].required_capability_ids,
        required_provider_kinds=("python_runtime",),
    ),
    "cloud_readonly_review": AssessmentTemplateDefinition(
        template_id="cloud_readonly_review",
        title_key="assessment.template.cloudReadonly.title",
        description_key="assessment.template.cloudReadonly.description",
        perspective_ids=("cloud",),
        default_assessment_focus=("cloud",),
        coverage_blueprint_refs=("cloud.v1",),
        suggested_preset_ids=("assessment",),
        suggested_agent_profile_ids=("runtime-v3-cloud-agent",),
        suggested_capability_packs=("cloud", "cloud-iac"),
        required_capability_ids=PERSPECTIVES["cloud"].required_capability_ids,
        required_provider_kinds=("python_runtime",),
    ),
    "supply_chain_review": AssessmentTemplateDefinition(
        template_id="supply_chain_review",
        title_key="assessment.template.supplyChain.title",
        description_key="assessment.template.supplyChain.description",
        perspective_ids=("supply_chain",),
        default_assessment_focus=("supply_chain",),
        coverage_blueprint_refs=("supply_chain.v1",),
        suggested_preset_ids=("assessment",),
        suggested_agent_profile_ids=("runtime-v3-whitebox-agent",),
        suggested_capability_packs=("supply-chain", "vuln-reports", "exec-whitebox"),
        required_capability_ids=PERSPECTIVES["supply_chain"].required_capability_ids,
        required_provider_kinds=("python_runtime",),
    ),
    "source_code_review": AssessmentTemplateDefinition(
        template_id="source_code_review",
        title_key="assessment.template.sourceCodeReview.title",
        description_key="assessment.template.sourceCodeReview.description",
        perspective_ids=("source_code",),
        default_assessment_focus=("source_code",),
        coverage_blueprint_refs=("source_code.v1",),
        suggested_preset_ids=("assessment",),
        suggested_agent_profile_ids=("runtime-v3-whitebox-agent",),
        suggested_capability_packs=(
            "whitebox-sourcegraph",
            "vulnerability-discovery",
            "exec-whitebox",
            "repair",
        ),
        default_delivery_contract=_SOURCE_CODE_DELIVERY,
        required_capability_ids=PERSPECTIVES["source_code"].required_capability_ids,
        required_provider_kinds=("python_runtime",),
    ),
    "host_ad_review": AssessmentTemplateDefinition(
        template_id="host_ad_review",
        title_key="assessment.template.hostAdReview.title",
        description_key="assessment.template.hostAdReview.description",
        perspective_ids=("host_ad",),
        default_assessment_focus=("host_ad",),
        coverage_blueprint_refs=("host_ad.v1",),
        suggested_preset_ids=("assessment",),
        suggested_agent_profile_ids=("runtime-v3-host-agent",),
        suggested_capability_packs=(
            "host-ad",
            "host-ad-deep",
            "host-ad-ldif",
            "host-baseline",
        ),
        default_delivery_contract=_HOST_AD_DELIVERY,
        required_capability_ids=PERSPECTIVES["host_ad"].required_capability_ids,
        required_provider_kinds=("python_runtime",),
    ),
    "source_code_review": AssessmentTemplateDefinition(
        template_id="source_code_review",
        title_key="assessment.template.sourceCodeReview.title",
        description_key="assessment.template.sourceCodeReview.description",
        perspective_ids=("source_code",),
        default_assessment_focus=("source_code",),
        coverage_blueprint_refs=("source_code.v1",),
        suggested_preset_ids=("assessment",),
        suggested_agent_profile_ids=("runtime-v3-whitebox-agent",),
        suggested_capability_packs=(
            "whitebox-sourcegraph",
            "vulnerability-discovery",
            "exec-whitebox",
            "repair",
        ),
        default_delivery_contract=_SOURCE_CODE_DELIVERY,
        required_capability_ids=PERSPECTIVES["source_code"].required_capability_ids,
        required_provider_kinds=("python_runtime",),
    ),
    "host_ad_review": AssessmentTemplateDefinition(
        template_id="host_ad_review",
        title_key="assessment.template.hostAdReview.title",
        description_key="assessment.template.hostAdReview.description",
        perspective_ids=("host_ad",),
        default_assessment_focus=("host_ad",),
        coverage_blueprint_refs=("host_ad.v1",),
        suggested_preset_ids=("assessment",),
        suggested_agent_profile_ids=("runtime-v3-host-agent",),
        suggested_capability_packs=(
            "host-ad",
            "host-ad-deep",
            "host-ad-ldif",
            "host-baseline",
        ),
        default_delivery_contract=_HOST_AD_DELIVERY,
        required_capability_ids=PERSPECTIVES["host_ad"].required_capability_ids,
        required_provider_kinds=("python_runtime",),
    ),
}


def perspective_ids() -> tuple[str, ...]:
    return tuple(PERSPECTIVES)


def perspective_definition(perspective_id: str) -> PerspectiveDefinition:
    try:
        return PERSPECTIVES[perspective_id]
    except KeyError as exc:
        raise KeyError(f"unknown assessment perspective: {perspective_id}") from exc


def coverage_blueprint(blueprint_id: str) -> CoverageBlueprintDefinition:
    try:
        return COVERAGE_BLUEPRINTS[blueprint_id]
    except KeyError as exc:
        raise KeyError(f"unknown coverage blueprint: {blueprint_id}") from exc


def validate_assessment_focus(values: tuple[str, ...]) -> tuple[str, ...]:
    unknown = tuple(value for value in values if value not in PERSPECTIVES)
    if unknown:
        raise ValueError(
            "unknown assessment perspective: " + ", ".join(unknown)
        )
    return tuple(sorted(set(values)))


def validate_coverage_blueprint_refs(values: tuple[str, ...]) -> tuple[str, ...]:
    unknown = tuple(value for value in values if value not in COVERAGE_BLUEPRINTS)
    if unknown:
        raise ValueError(
            "unknown coverage blueprint: " + ", ".join(unknown)
        )
    return tuple(sorted(set(values)))


def template_definition(template_id: str) -> AssessmentTemplateDefinition:
    try:
        return ASSESSMENT_TEMPLATES[template_id]
    except KeyError as exc:
        raise KeyError(f"unknown assessment template: {template_id}") from exc


def default_work_item_origin() -> WorkItemOrigin:
    return WorkItemOrigin.MANUAL


__all__ = [
    "ASSESSMENT_TEMPLATES",
    "AssessmentTemplateDefinition",
    "COVERAGE_BLUEPRINTS",
    "PERSPECTIVES",
    "PerspectiveDefinition",
    "assert_workflow_free",
    "coverage_blueprint",
    "default_work_item_origin",
    "perspective_definition",
    "perspective_ids",
    "template_definition",
    "validate_assessment_focus",
    "validate_coverage_blueprint_refs",
]
