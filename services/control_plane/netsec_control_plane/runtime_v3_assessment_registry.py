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
            result_kinds=("http_response",),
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
            result_kinds=("api_schema", "api_graphql_schema", "api_asyncapi", "api_grpc_proto", "api_openapi_diff"),
            required=False,
            evidence_standard_key="assessment.blueprint.standard.explicitApiObservation",
        ),
    ),
)


COVERAGE_BLUEPRINTS: dict[str, CoverageBlueprintDefinition] = {
    _ATTACK_SURFACE_BLUEPRINT.blueprint_id: _ATTACK_SURFACE_BLUEPRINT,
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
        missing_capabilities=(
            "cloud.readonly.inventory",
            "cloud.iam.relationship.analyze",
            "cloud.exposure.graph",
        ),
        missing_providers=("aws_readonly", "azure_readonly", "gcp_readonly"),
        coverage_blueprint_id="cloud.v1",
        static_blocked_reason_key="assessment.perspective.cloud.blockedCapability",
    ),
    "supply_chain": PerspectiveDefinition(
        perspective_id="supply_chain",
        display_name_key="assessment.perspective.supplyChain",
        description_key="assessment.perspective.supplyChain.description",
        required_packs=("supply-chain",),
        missing_capabilities=(
            "supply_chain.entity.project",
            "supply_chain.relation.dependsOn",
            "supply_chain.build.provenance",
        ),
        missing_providers=("sbom_entity_provider", "build_provenance_provider"),
        coverage_blueprint_id="supply_chain.v1",
        static_blocked_reason_key="assessment.perspective.supplyChain.blockedCapability",
    ),
    "host_ad": PerspectiveDefinition(
        perspective_id="host_ad",
        display_name_key="assessment.perspective.hostAd",
        description_key="assessment.perspective.hostAd.description",
        required_packs=("host-ad",),
        missing_capabilities=(
            "host.live.inventory",
            "ad.trust.relation.analyze",
            "host.acl.relationship.analyze",
        ),
        missing_providers=("ssh_readonly", "smb_readonly", "winrm_readonly", "kerberos_readonly"),
        coverage_blueprint_id="host_ad.v1",
        static_blocked_reason_key="assessment.perspective.hostAd.blockedCapability",
    ),
    "source_code": PerspectiveDefinition(
        perspective_id="source_code",
        display_name_key="assessment.perspective.sourceCode",
        description_key="assessment.perspective.sourceCode.description",
        required_packs=("whitebox-sourcegraph",),
        missing_capabilities=(
            "source.entity.projection",
            "source.relation.callGraph",
            "source.relation.dataFlow",
        ),
        missing_providers=("source_graph_projector",),
        coverage_blueprint_id="source_code.v1",
        static_blocked_reason_key="assessment.perspective.sourceCode.blockedCapability",
    ),
}


_ATTACK_DELIVERY = WorkSessionDeliveryContract(
    task_type="recon",
    verification_mode="report",
    preset_id="assessment",
    continuity_mode="single_run",
    capability_packs=("recon", "recon-results", "web-api"),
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
        required_capability_ids=PERSPECTIVES["cloud"].missing_capabilities,
        required_provider_kinds=PERSPECTIVES["cloud"].missing_providers,
        static_blocked_reason_key="assessment.perspective.cloud.blockedCapability",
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
        required_capability_ids=PERSPECTIVES["supply_chain"].missing_capabilities,
        required_provider_kinds=PERSPECTIVES["supply_chain"].missing_providers,
        static_blocked_reason_key="assessment.perspective.supplyChain.blockedCapability",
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
