import type { Localizer } from "../i18n";
import type { NormalizedCapabilityResult } from "../types/product-v3";

export type DomainResultGroup =
  | "recon_osint"
  | "web_api"
  | "whitebox_repair"
  | "crypto_re_pwn"
  | "forensics_adversarial"
  | "host_ad"
  | "cloud"
  | "supply_chain"
  | "exploitation_e2e"
  | "competition"
  | "external_tools"
  | "unknown";

export const DOMAIN_RESULT_GROUPS: readonly DomainResultGroup[] = [
  "recon_osint",
  "web_api",
  "whitebox_repair",
  "crypto_re_pwn",
  "forensics_adversarial",
  "host_ad",
  "cloud",
  "supply_chain",
  "exploitation_e2e",
  "competition",
  "external_tools",
];

export const DOMAIN_RESULT_FILTER_GROUPS: readonly DomainResultGroup[] = [
  ...DOMAIN_RESULT_GROUPS,
  "unknown",
];

export const DOMAIN_RESULT_GROUP_META: Record<
  DomainResultGroup,
  { labelKey: string; color: string }
> = {
  recon_osint: { labelKey: "g54c.result.group.reconOsint", color: "cyan" },
  web_api: { labelKey: "g54c.result.group.webApi", color: "blue" },
  whitebox_repair: { labelKey: "g54c.result.group.whiteboxRepair", color: "geekblue" },
  crypto_re_pwn: { labelKey: "g54c.result.group.cryptoRePwn", color: "purple" },
  forensics_adversarial: { labelKey: "g54c.result.group.forensicsAdversarial", color: "volcano" },
  host_ad: { labelKey: "g54c.result.group.hostAd", color: "gold" },
  cloud: { labelKey: "g54c.result.group.cloud", color: "magenta" },
  supply_chain: { labelKey: "g54c.result.group.supplyChain", color: "green" },
  exploitation_e2e: { labelKey: "g54c.result.group.exploitationE2e", color: "red" },
  competition: { labelKey: "g54c.result.group.competition", color: "orange" },
  external_tools: { labelKey: "g54c.result.group.externalTools", color: "cyan" },
  unknown: { labelKey: "g54c.result.group.unknown", color: "default" },
};

const EXACT_GROUPS: Record<string, DomainResultGroup> = {
  dns_records: "recon_osint",
  dns_reverse: "recon_osint",
  network_expansion: "recon_osint",
  tls_certificate: "recon_osint",
  tcp_probe: "recon_osint",
  recon_nmap_xml: "recon_osint",
  recon_rdap_record: "recon_osint",
  recon_asn_record: "recon_osint",
  osint_entities: "recon_osint",
  osint_source_profile: "recon_osint",
  osint_correlation: "recon_osint",
  osint_source_registry: "recon_osint",
  http_response: "web_api",
  osint_http_response: "web_api",
  browser: "web_api",
  web_session: "web_api",
  api_schema: "web_api",
  api_graphql_schema: "web_api",
  api_asyncapi: "web_api",
  api_grpc_proto: "web_api",
  api_openapi_diff: "web_api",
  api_websocket_transcript: "web_api",
  api_grpc_health: "web_api",
  api_grpc_response: "web_api",
  source_graph: "whitebox_repair",
  source_index: "whitebox_repair",
  source_search: "whitebox_repair",
  source_file: "whitebox_repair",
  workspace_patch: "whitebox_repair",
  patch_diff: "whitebox_repair",
  vuln_sarif_report: "whitebox_repair",
  dependency_lock: "whitebox_repair",
  project_build: "whitebox_repair",
  project_build_graph: "whitebox_repair",
  network_tunnel: "exploitation_e2e",
  process: "exploitation_e2e",
  process_result: "exploitation_e2e",
  shell_result: "exploitation_e2e",
  python_result: "exploitation_e2e",
  quickjs_result: "exploitation_e2e",
  ad_identities: "host_ad",
  ad_ldif_directory: "host_ad",
  ad_ldap_query: "host_ad",
  ad_smb_negotiate: "host_ad",
  ad_kerberos_preflight: "host_ad",
  ad_winrm_identify: "host_ad",
  host_linux_baseline: "host_ad",
  cloud_inventory: "cloud",
  cloud_cli: "cloud",
  cloud_iam_relationships: "cloud",
  cloud_exposure_graph: "cloud",
  iam_policy: "cloud",
  k8s_manifests: "cloud",
  cloud_terraform: "cloud",
  supply_chain_osv_records: "supply_chain",
  supply_chain_entities: "supply_chain",
  supply_chain_relations: "supply_chain",
  supply_chain_build_provenance: "supply_chain",
  flag_candidates: "competition",
  evaluator: "competition",
  evaluator_submission: "competition",
  adversarial_telemetry: "forensics_adversarial",
  external_cli_result: "external_tools",
};

const PREFIX_GROUPS: ReadonlyArray<[string, DomainResultGroup]> = [
  ["osint_", "recon_osint"],
  ["recon_", "recon_osint"],
  ["web_", "web_api"],
  ["api_", "web_api"],
  ["source_", "whitebox_repair"],
  ["whitebox_", "whitebox_repair"],
  ["vuln_", "whitebox_repair"],
  ["patch_", "whitebox_repair"],
  ["repair_", "whitebox_repair"],
  ["dependency_", "whitebox_repair"],
  ["project_build", "whitebox_repair"],
  ["crypto_", "crypto_re_pwn"],
  ["number_theory", "crypto_re_pwn"],
  ["binary_", "crypto_re_pwn"],
  ["reverse_", "crypto_re_pwn"],
  ["pwn_", "crypto_re_pwn"],
  ["rop_", "crypto_re_pwn"],
  ["forensics_", "forensics_adversarial"],
  ["adversarial_", "forensics_adversarial"],
  ["ad_", "host_ad"],
  ["host_", "host_ad"],
  ["cloud_", "cloud"],
  ["iam_", "cloud"],
  ["k8s_", "cloud"],
  ["supply_chain_", "supply_chain"],
  ["workspace_", "whitebox_repair"],
  ["workspace.", "whitebox_repair"],
  ["container_", "exploitation_e2e"],
  ["mobile_", "crypto_re_pwn"],
  ["ctf_", "competition"],
  ["benchmark_", "competition"],
  ["evaluator_", "competition"],
];

const CAPABILITY_PREFIX_GROUPS: ReadonlyArray<[string, DomainResultGroup]> = [
  ["recon.", "recon_osint"],
  ["osint.", "recon_osint"],
  ["web.", "web_api"],
  ["api.", "web_api"],
  ["whitebox.", "whitebox_repair"],
  ["discovery.source", "whitebox_repair"],
  ["vuln.", "whitebox_repair"],
  ["repair.", "whitebox_repair"],
  ["dependency.", "whitebox_repair"],
  ["crypto.", "crypto_re_pwn"],
  ["binary.", "crypto_re_pwn"],
  ["reverse.", "crypto_re_pwn"],
  ["pwn.", "crypto_re_pwn"],
  ["rop.", "crypto_re_pwn"],
  ["forensics.", "forensics_adversarial"],
  ["adversarial.", "forensics_adversarial"],
  ["host.", "host_ad"],
  ["ad.", "host_ad"],
  ["cloud.", "cloud"],
  ["iam.", "cloud"],
  ["k8s.", "cloud"],
  ["supply_chain.", "supply_chain"],
  ["workspace.", "whitebox_repair"],
  ["container.", "exploitation_e2e"],
  ["network.", "exploitation_e2e"],
  ["mobile.", "crypto_re_pwn"],
  ["ctf.", "competition"],
  ["benchmark.", "competition"],
  ["evaluator.", "competition"],
];

export function domainResultGroup(
  resultKind: string,
  capabilityId = "",
): DomainResultGroup {
  const kind = String(resultKind || "").trim().toLowerCase();
  const exact = EXACT_GROUPS[kind];
  if (exact) return exact;
  const resultPrefix = PREFIX_GROUPS.find(([prefix]) => kind.startsWith(prefix));
  if (resultPrefix) return resultPrefix[1];
  const capability = String(capabilityId || "").trim().toLowerCase();
  const capabilityPrefix = CAPABILITY_PREFIX_GROUPS.find(([prefix]) =>
    capability.startsWith(prefix),
  );
  return capabilityPrefix?.[1] || "unknown";
}

export function domainResultGroupLabel(
  L: Localizer,
  group: DomainResultGroup,
): string {
  return L(DOMAIN_RESULT_GROUP_META[group].labelKey);
}

const GROUP_FIELD_PRIORITIES: Record<DomainResultGroup, readonly string[]> = {
  recon_osint: [
    "port", "protocol", "service", "service_version", "product", "version",
    "dns_names", "subject", "issuer", "addresses", "network", "asn", "country",
    "source", "vetted", "reputation", "source_type", "role",
  ],
  web_api: [
    "status", "method", "url", "rpc_status", "transport", "security",
    "operation_count", "login_form_present", "cookie_names", "body_truncated",
    "frame_count", "total_bytes", "subprotocol", "health_status",
  ],
  whitebox_repair: [
    "language", "module", "path", "line", "symbol_count", "import_count",
    "call_count", "file_count", "rule_id", "level", "severity", "message",
    "verified", "parse_error", "analysis_complete", "engine", "rule_source",
    "report_path", "manifest_count", "build_edge_count", "parse_error_count",
  ],
  crypto_re_pwn: [
    "algorithm", "modulus_bits", "factors_found", "entropy", "bits", "format",
    "architecture", "elf_class", "recognized", "file_type", "gadgets_found", "count",
    "backend", "entry_point", "pseudocode_truncated", "output_path", "package",
    "class_count", "method_count", "source_truncated", "glibc_version", "build_id",
  ],
  forensics_adversarial: [
    "format", "media_type", "file_type", "size", "hash", "event_count",
    "entry_count", "table_count", "timeline_count", "truncated_input",
    "source_mode", "listener_id", "listening", "peer", "bytes", "timed_out",
  ],
  host_ad: [
    "dn", "name", "sam_account_name", "member_count", "group_count", "reachable",
    "port", "protocol", "tls", "baseline", "delegation",
  ],
  cloud: [
    "provider", "account", "region", "resource_type", "policy_id", "public",
    "public_ip", "network", "direction", "protocol", "ports", "scheme", "attached_resources",
  ],
  supply_chain: [
    "ecosystem", "package", "version", "licenses", "spdx_id", "build_type",
    "builder_id", "slsa_version", "artifact_count", "material_count", "record_count",
    "unresolved_edge_count", "unsupported_relation_count",
  ],
  exploitation_e2e: [
    "target", "verification", "cleanup_state", "result_kind", "method", "status",
    "reachable", "source", "kind", "running", "listener_verified", "local_listener",
    "pivot", "tunnel_id", "verification_method",
  ],
  competition: [
    "kind", "status", "official", "verified", "answer_present", "submission_id",
    "score", "pattern_sha256", "value_sha256", "value_length",
  ],
  external_tools: [
    "exit_code", "output_mode", "projected", "asset_count", "coverage_count",
    "signal_count", "relation_count", "parse_error",
  ],
  unknown: [],
};

export function domainFieldPriority(group: DomainResultGroup): readonly string[] {
  return GROUP_FIELD_PRIORITIES[group] || GROUP_FIELD_PRIORITIES.unknown;
}

const NON_DISPLAY_RESULT_FIELDS = new Set([
  "submission_id",
  "pattern_sha256",
  "value_sha256",
]);

export function orderedResultFields(
  attributes: Record<string, unknown>,
  group: DomainResultGroup,
  limit: number,
): Array<[string, unknown]> {
  const priority = domainFieldPriority(group);
  const entries = Object.entries(attributes || {}).filter(([key, value]) =>
    !NON_DISPLAY_RESULT_FIELDS.has(key)
    && value !== null
    && value !== undefined
    && value !== "",
  );
  entries.sort(([left], [right]) => {
    const leftIndex = priority.indexOf(left);
    const rightIndex = priority.indexOf(right);
    const leftRank = leftIndex === -1 ? priority.length : leftIndex;
    const rightRank = rightIndex === -1 ? priority.length : rightIndex;
    return leftRank - rightRank || left.localeCompare(right);
  });
  return entries.slice(0, Math.max(0, limit));
}

export function resultGroupFor(result: NormalizedCapabilityResult): DomainResultGroup {
  return domainResultGroup(result.result_kind, result.capability_id);
}
