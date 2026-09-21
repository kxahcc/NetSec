import { Fragment, useEffect, useMemo, useState } from "react";
import type { Dispatch, SetStateAction } from "react";
import { Alert, Button, Checkbox, Form, Input, Pagination, Select, Space, Tooltip } from "antd";
import {
  ArrowDownOutlined,
  ArrowUpOutlined,
  CheckOutlined,
  SearchOutlined,
  SortAscendingOutlined,
} from "@ant-design/icons";
import { AdvancedSection, WorkspaceOverview } from "../../components/product-workspace";
import { ReconBoard } from "../../components/recon-board";
import { TaskScopeSwitcher } from "../../components/task-scope-switcher";
import { Stage1ResultDetails } from "../../components/agent-execution-details";
import { AsmDepthPanel } from "./AsmDepthPanel";
import { maskInternalId, workerLabel } from "../../components/agent-conversation-labels";
import { observedLabel } from "../../product/observed-value";
import { flowBlockerLabel } from "../../product/flow-messages";
import { intakeNoteLabel } from "../../product/intake-note-messages";
import { toolLabel, toolLabelList } from "../../product/tool-labels";
import { Badge, Empty, Panel } from "../../components/ui";
import { api } from "../../api";
import {
  assetStatusTone,
  attentionTone,
  confidenceTone,
  coverageTone,
  ownershipTone,
  priorityTone,
  severityTone,
} from "../../badge-tones";
import type {
  Asset,
  AssetGraphResponse,
  AsmDepthExposureView,
  AsmDepthViewResponse,
  FlowStateResponse,
  HostRunRecord,
  WebAssessmentResponse,
  WebServiceObservation,
  WebSurfaceProbeResponse,
} from "../../types";
import { attentionLevel, assetAttentionScore, type AttentionLevel } from "../../asset-risk";
import { compact } from "../../ui-format";
import { AssetGraphViz, graphRelationLabel, humanServiceLabel } from "../../visuals";

type AssetFormState = {
  assetType: string;
  value: string;
  riskFlag: string;
};

/** The asset types the contract accepts (`AssetType` in the shared models). */
const MANUAL_ASSET_TYPES = [
  "url",
  "root_domain",
  "subdomain",
  "ip",
  "cidr",
  "asn",
  "service",
  "certificate",
] as const;

/** The risk flags the platform understands, in the order an operator would think of them. */
const MANUAL_RISK_FLAGS = [
  "critical",
  "high",
  "medium",
  "low",
  "exposed_admin",
  "exposed_api",
  "waf",
  "cdn",
  "shared_ip",
  "third_party",
] as const;

type RunAction = (action: () => Promise<unknown> | unknown, label?: string) => void;

type Stage1RecommendationItem = {
  asset_id: string;
  value: string;
  asset_type: string;
  attention_score: number;
  attention_level: string;
  live_service_count: number;
  reasons: string[];
  /** "model" = the mapping agent decided this priority; "rule-fallback" = the platform's rules. */
  source?: string;
  reason?: string;
  evidence_ref_count?: number;
};

type Stage1ClusterItem = {
  cluster_type: string;
  key: string;
  member_count: number;
  member_asset_ids: string[];
  representative_value: string;
  note: string;
};

type Stage1PathItem = {
  path_id: string;
  asset_id: string;
  asset_value: string;
  service: string;
  channel_type: string;
  finding_id: string;
  finding_title: string;
  url: string;
  validation_tool: string;
  gate: string;
  attention_score: number;
  source?: string;
  validation_rationale?: string;
};

type TestIdentityRow = {
  identity_id: string;
  label: string;
  kind: string;
  target: string;
  username: string;
  has_secret?: boolean;
};

type RunAnalyticsRow = {
  worker_kind: string;
  task_count: number;
  completed: number;
  failed: number;
  blocked: number;
  tool_call_count: number;
  total_tokens: number;
  latency_ms: number;
};

type RunAnalyticsPayload = {
  task_count: number;
  totals: RunAnalyticsRow & { envelope_count: number; blocker_count: number };
  by_worker_kind: RunAnalyticsRow[];
  llm_usage?: {
    model_call_count?: number;
    completed_calls?: number;
    failed_calls?: number;
    prompt_tokens?: number;
    completion_tokens?: number;
    total_tokens?: number;
  };
};

type Stage1AttackPathView = {
  path_id: string;
  title: string;
  priority: string;
  confidence: number;
  rationale: string;
  chain: string[];
  validation_sequence: string[];
};

type GraphExpandNode = {
  labels: string[];
  properties: Record<string, string | number | null | string[]>;
};

type GraphExpandEdge = {
  type: string;
  start: string;
  start_label: string;
  start_value?: string;
  end: string;
  end_label: string;
  end_value?: string;
};

type TechnologyCategory = "server" | "runtime" | "framework" | "library" | "platform" | "application" | "signal" | "other";

type TechnologyRecord = {
  name: string;
  version: string;
  category: TechnologyCategory;
  sources: string[];
  endpoints: string[];
  evidenceCount: number;
  evidenceRefs: string[];
  rawValues: string[];
  confidence: number;
};

type TechnologySortKey = "name" | "version" | "category" | "endpoints" | "evidence" | "confidence";
type TechnologyEvidenceFilter = "all" | "bound" | "observation";
type AssetSortKey = "value" | "type" | "status" | "attention" | "coverage" | "ownership" | "sources";
type SortDirection = "asc" | "desc";

const TECHNOLOGY_CATEGORY_KEYS: Record<TechnologyCategory, string> = {
  server: "generated.technologyCategoryServer",
  runtime: "generated.technologyCategoryRuntime",
  framework: "generated.technologyCategoryFramework",
  library: "generated.technologyCategoryLibrary",
  platform: "generated.technologyCategoryPlatform",
  application: "generated.technologyCategoryApplication",
  signal: "generated.technologyCategorySignal",
  other: "generated.technologyCategoryOther",
};

/**
 * One pager for every list on the assets page, so "how much is there / where am
 * I" always reads the same instead of each panel inventing its own footer.
 */
function ListPager({
  total,
  pageSize,
  page,
  onChange,
}: {
  total: number;
  pageSize: number;
  page: number;
  onChange: (page: number) => void;
}) {
  if (total <= pageSize) return null;
  return (
    <Pagination
      className="list-pager"
      size="small"
      current={page}
      pageSize={pageSize}
      total={total}
      showSizeChanger={false}
      onChange={onChange}
      showTotal={(count, range) => `${range[0]}-${range[1]} / ${count}`}
    />
  );
}

function canonicalTechnologyName(value: string): string {
  const normalized = value.trim().replace(/\s+/g, " ");
  const aliases: Array<[RegExp, string]> = [
    [/^apache(?:\s+http\s+server)?$/i, "Apache HTTP Server"],
    [/^basehttp(?:\s+server)?$/i, "BaseHTTP"],
    [/^node(?:\.js)?$/i, "Node.js"],
    [/^python$/i, "Python"],
    // Display aliases are generic normalisations only: a product name from one
    // particular lab must never be hard-coded here.
    [/^title signal$/i, "Page title signal"],
    [/^waf provider signal$/i, "WAF provider signal"],
    [/^cdn provider signal$/i, "CDN provider signal"],
    [/^page title signal$/i, "Page title signal"],
    [/^server header signal$/i, "Server header signal"],
    [/^powered-by signal$/i, "Powered-by signal"],
    [/^phpsessid sessions?$/i, "PHP session cookie"],
    [/^security cookie$/i, "Security cookie"],
  ];
  return aliases.find(([pattern]) => pattern.test(normalized))?.[1] || normalized;
}

function technologyCategory(name: string): TechnologyCategory {
  const value = name.toLowerCase();
  if (/cookie|session|waf|cdn|captcha|challenge|title signal|page title|server header|powered by/.test(value)) {
    return "signal";
  }
  if (/apache|nginx|iis|caddy|lighttpd|tomcat|gunicorn|uvicorn|httpd|basehttp/.test(value)) return "server";
  if (/php|node(?:\.js)?|python|ruby|java|\.net|perl|go runtime/.test(value)) return "runtime";
  if (/laravel|django|rails|spring|express|flask|symfony|wordpress|drupal|react|vue|angular/.test(value)) return "framework";
  if (/jquery|bootstrap|lodash|axios|graphql|swagger|openapi|webpack/.test(value)) return "library";
  if (/debian|ubuntu|linux|windows|freebsd|alpine|unix/.test(value)) return "platform";
  if (/application|app\b/.test(value)) return "application";
  return "other";
}

function normalizeTechnologySource(value: string | null | undefined): string {
  const normalized = String(value || "").trim().toLowerCase().replace(/\s+/g, "_");
  const aliases: Record<string, string> = {
    target_seed: "target_seed",
    operator_scope: "target_seed",
    operator: "target_seed",
    curl_http_probe: "curl_http_probe",
    curl: "curl_http_probe",
    httpx: "httpx_probe",
    httpx_probe: "httpx_probe",
    whatweb: "whatweb_fingerprint",
    whatweb_fingerprint: "whatweb_fingerprint",
    "web_surface_probe": "web_surface_probe",
    "web_surface_assessment": "web_surface_probe",
    "web_surface_summary": "web_surface_summary",
    "web_surface_probe_": "web_surface_probe",
    "web_surface_probe_ ": "web_surface_probe",
  };
  return aliases[normalized] || normalized || "web_surface_summary";
}

function technologySourceLabel(
  value: string | null | undefined,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  const labels: Record<string, string> = {
    target_seed: "generated.technologySourceTargetSeed",
    curl_http_probe: "generated.technologySourceCurlHttpProbe",
    httpx_probe: "generated.technologySourceHttpxProbe",
    whatweb_fingerprint: "generated.technologySourceWhatweb",
    web_surface_probe: "generated.technologySourceWebSurfaceProbe",
    web_surface_summary: "generated.technologySourceWebSurfaceSummary",
  };
  const normalized = normalizeTechnologySource(value);
  return labels[normalized] ? L(labels[normalized]) : String(value || "-").replace(/_/g, " ");
}

const TECHNOLOGY_NAME_KEYS: Record<string, string> = {
  "page title signal": "generated.technologyNamePageTitleSignal",
  "waf provider signal": "generated.technologyNameWafProviderSignal",
  "cdn provider signal": "generated.technologyNameCdnProviderSignal",
  "server header signal": "generated.technologyNameServerHeaderSignal",
  "powered-by signal": "generated.technologyNamePoweredBySignal",
  "php session cookie": "generated.technologyNamePhpSessionCookie",
  "security cookie": "generated.technologyNameSecurityCookie",
};

function technologyNameLabel(
  value: string,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  const key = TECHNOLOGY_NAME_KEYS[value.toLowerCase()];
  return key ? L(key) : value;
}

function normalizeTechnologyVersion(value: string): string {
  return String(value || "")
    .trim()
    .replace(/^v/i, "")
    .replace(/_/g, ".")
    .replace(/\s+/g, "-")
    .toLowerCase();
}

function boundedConfidence(value: unknown): number {
  const confidence = Number(value);
  if (!Number.isFinite(confidence)) return 0;
  return Math.max(0, Math.min(1, confidence));
}

function technologyVersionFamily(value: string): string {
  const normalized = normalizeTechnologyVersion(value);
  const match = normalized.match(/^(\d+(?:\.\d+)*)(?:-[a-z][a-z0-9.+-]*)?$/i);
  return match?.[1] || normalized;
}

function versionSpecificity(value: string): number {
  return /-(?:dev|development|alpha|beta|rc|preview|nightly)(?:[-.]\d+)?$/i.test(value) ? 1 : 0;
}

function normalizeReleaseSuffix(value: string): string {
  const normalized = value.trim().toLowerCase().replace(/\s+/g, "-");
  if (normalized === "development" || normalized === "develop") return "dev";
  return normalized;
}

function splitTechnology(value: string): Array<{ name: string; version: string }> {
  const normalized = value.trim().replace(/\s+/g, " ");
  if (!normalized) return [];
  const metadata = normalized.match(
    /^(title(?:\s+signal)?|waf-provider(?:\s+signal)?|cdn-provider(?:\s+signal)?|powered-by(?:\s+signal)?|server-header(?:\s+signal)?)\s*:\s*(.+)$/i,
  );
  if (metadata) {
    const label = metadata[1].toLowerCase().replace(/-/g, " ");
    const signalName = label.endsWith(" signal") ? label : `${label} signal`;
    return [{ name: canonicalTechnologyName(signalName), version: metadata[2].trim() }];
  }

  const releaseSuffix = normalized.match(/\s+\*([^*]+)\*\s*$/)?.[1] || "";
  const withoutDecoration = normalized
    .replace(/\s+\*[^*]+\*\s*$/, "")
    .replace(/\s+\([^)]*\)\s*$/, "")
    .trim();
  const trailingVersion = withoutDecoration.match(
    /^(.+?)[/: ]\s*(v?\d+(?:[._-]\d+)+(?:[-_][a-z][a-z0-9.+-]*)?)$/i,
  );
  if (trailingVersion) {
    const version = normalizeTechnologyVersion(trailingVersion[2]);
    const decoratedVersion = releaseSuffix
      ? `${version}-${normalizeReleaseSuffix(releaseSuffix)}`
      : version;
    return [{
      name: canonicalTechnologyName(trailingVersion[1].trim()),
      version: decoratedVersion,
    }];
  }

  // Fingerprint tools commonly concatenate product/version pairs in one value,
  // such as "BaseHTTP/0.6 Python/3.13.14"; extract every pair before falling
  // back to a single unversioned observation.
  const versionPattern =
    /(?:^|[\s,;])([A-Za-z][A-Za-z0-9.+-]*(?:\s+[A-Za-z][A-Za-z0-9.+-]*){0,2})\s*(?:[/:\s])\s*(v?\d+(?:[._-]\d+)+(?:[-_][a-z][a-z0-9.+-]*)?)(?=$|[\s,(;])/gi;
  const matches = Array.from(normalized.matchAll(versionPattern)).map((match) => ({
    name: canonicalTechnologyName(match[1].trim()),
    version: normalizeTechnologyVersion(match[2]),
  }));
  if (matches.length) return matches;

  return [{ name: canonicalTechnologyName(normalized.replace(/\s*\([^)]*\)$/, "")), version: "" }];
}

function observationEndpoint(observation: WebServiceObservation): string {
  if (observation.url) return observation.url;
  const scheme = observation.scheme || "http";
  const port = observation.port ? `:${observation.port}` : "";
  return `${scheme}://${observation.host}${port}`;
}

function buildTechnologyRecords(
  observations: WebServiceObservation[],
  globalTechnologies: string[] = [],
): TechnologyRecord[] {
  const records = new Map<string, TechnologyRecord>();
  const addToken = (
    raw: string,
    token: { name: string; version: string },
    observation?: WebServiceObservation,
    sourceOverride?: string,
  ) => {
    const { name, version } = token;
    if (!name) return;
    const isSignal = technologyCategory(name) === "signal";
    const normalizedVersion = isSignal ? version.trim() : normalizeTechnologyVersion(version);
    const key = `${name.toLowerCase()}|${isSignal ? normalizedVersion.toLowerCase() : technologyVersionFamily(normalizedVersion)}`;
    const current = records.get(key) || {
      name,
      version: normalizedVersion,
      category: technologyCategory(name),
      sources: [],
      endpoints: [],
      evidenceCount: 0,
      evidenceRefs: [],
      rawValues: [],
      confidence: 0,
    };
    if (
      normalizedVersion &&
      (!current.version || versionSpecificity(normalizedVersion) > versionSpecificity(current.version))
    ) {
      current.version = normalizedVersion;
    }
    const source = normalizeTechnologySource(sourceOverride || observation?.source_tool);
    if (!current.sources.includes(source)) current.sources.push(source);
    if (!current.rawValues.includes(raw)) current.rawValues.push(raw);
    if (observation) {
      const endpoint = observationEndpoint(observation);
      if (!current.endpoints.includes(endpoint)) current.endpoints.push(endpoint);
      (observation.evidence_refs || []).forEach((reference) => {
        const rawReference: unknown = reference;
        const referenceRecord =
          rawReference && typeof rawReference === "object"
            ? (rawReference as { evidence_id?: unknown; artifact_uri?: unknown; confidence?: unknown })
            : null;
        const value = String(
          typeof rawReference === "string"
            ? rawReference
            : referenceRecord?.evidence_id || referenceRecord?.artifact_uri || "",
        ).trim();
        if (value && !current.evidenceRefs.includes(value)) current.evidenceRefs.push(value);
        current.confidence = Math.max(
          current.confidence,
          boundedConfidence(referenceRecord?.confidence),
        );
      });
      current.evidenceCount = current.evidenceRefs.length;
    }
    records.set(key, current);
  };
  const add = (raw: string, observation?: WebServiceObservation, sourceOverride?: string) => {
    splitTechnology(raw).forEach((token) => addToken(raw, token, observation, sourceOverride));
  };
  observations.forEach((observation) => (observation.technologies || []).forEach((technology) => add(technology, observation)));
  globalTechnologies.forEach((technology) => add(technology, undefined, "web_surface_summary"));

  const mergeInto = (target: TechnologyRecord, source: TechnologyRecord) => {
    source.sources.forEach((value) => {
      if (!target.sources.includes(value)) target.sources.push(value);
    });
    source.endpoints.forEach((value) => {
      if (!target.endpoints.includes(value)) target.endpoints.push(value);
    });
    source.rawValues.forEach((value) => {
      if (!target.rawValues.includes(value)) target.rawValues.push(value);
    });
    source.evidenceRefs.forEach((value) => {
      if (!target.evidenceRefs.includes(value)) target.evidenceRefs.push(value);
    });
    target.confidence = Math.max(target.confidence, source.confidence);
    target.evidenceCount = target.evidenceRefs.length;
  };
  const grouped = new Map<string, TechnologyRecord[]>();
  records.forEach((record) => {
    const key = record.name.toLowerCase();
    grouped.set(key, [...(grouped.get(key) || []), record]);
  });
  const finalized: TechnologyRecord[] = [];
  grouped.forEach((variants) => {
    const versioned = variants.filter((variant) => variant.version);
    const unversioned = variants.filter((variant) => !variant.version);
    if (versioned.length === 1 && unversioned.length) {
      const target = versioned[0];
      unversioned.forEach((variant) => mergeInto(target, variant));
      finalized.push(target);
      return;
    }
    finalized.push(...variants);
  });
  const categoryOrder: Record<TechnologyCategory, number> = {
    server: 0,
    runtime: 1,
    framework: 2,
    library: 3,
    platform: 4,
    application: 5,
    signal: 6,
    other: 7,
  };
  return finalized.sort((left, right) =>
    categoryOrder[left.category] - categoryOrder[right.category]
      || left.name.localeCompare(right.name)
      || left.version.localeCompare(right.version),
  );
}

function technologyDisplayLabel(
  record: TechnologyRecord,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  const name = technologyNameLabel(record.name, L);
  if (!record.version) return name;
  return record.category === "signal" ? `${name}: ${record.version}` : `${name} v${record.version}`;
}

function effectiveAssetStatus(asset: Asset): string {
  return asset.status === "approved" || Boolean(asset.approved_at) ? "approved" : asset.status;
}

function compareText(left: string, right: string, direction: SortDirection): number {
  const result = left.localeCompare(right, undefined, { sensitivity: "base", numeric: true });
  return direction === "asc" ? result : -result;
}

function compareNumber(left: number, right: number, direction: SortDirection): number {
  const result = left - right;
  return direction === "asc" ? result : -result;
}

function SortableAssetHeader({
  label,
  sortKey,
  activeSortKey,
  direction,
  onChange,
  hint,
}: {
  label: string;
  sortKey: AssetSortKey;
  activeSortKey: AssetSortKey;
  direction: SortDirection;
  onChange: (sortKey: AssetSortKey) => void;
  /** What this column means, for the columns whose name alone reads like a verdict. */
  hint?: string;
}) {
  const active = sortKey === activeSortKey;
  return (
    <Tooltip title={hint}>
      <Button
        type="text"
        size="small"
        className="asset-sort-button"
        onClick={() => onChange(sortKey)}
        icon={
          active
            ? direction === "asc"
              ? <ArrowUpOutlined />
              : <ArrowDownOutlined />
            : <SortAscendingOutlined />
        }
        aria-label={label}
        title={hint || label}
      >
        {label}
      </Button>
    </Tooltip>
  );
}

function TechnologyInventory({
  records,
  L,
  cveIndex,
}: {
  records: TechnologyRecord[];
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
  cveIndex?: Map<string, AsmDepthExposureView[]>;
}) {
  const [technologyQuery, setTechnologyQuery] = useState("");
  const [technologyCategoryFilter, setTechnologyCategoryFilter] = useState<"all" | TechnologyCategory>("all");
  const [technologyEvidenceFilter, setTechnologyEvidenceFilter] = useState<TechnologyEvidenceFilter>("all");
  const [technologySortKey, setTechnologySortKey] = useState<TechnologySortKey>("category");
  const [technologySortDirection, setTechnologySortDirection] = useState<SortDirection>("asc");
  const [technologyPage, setTechnologyPage] = useState(1);
  const TECHNOLOGY_PAGE_SIZE = 6;
  const [technologyPageSize, setTechnologyPageSize] = useState(TECHNOLOGY_PAGE_SIZE);
  const categoryOrder: TechnologyCategory[] = [
    "server",
    "runtime",
    "framework",
    "library",
    "platform",
    "application",
    "signal",
    "other",
  ];

  useEffect(() => {
    setTechnologyPage(1);
  }, [
    technologyQuery,
    technologyCategoryFilter,
    technologyEvidenceFilter,
    technologySortKey,
    technologySortDirection,
    records.length,
  ]);

  if (!records.length) return <p className="muted">{L("generated.noTechnologyObservations")}</p>;
  const evidenceBoundCount = records.filter((record) => record.evidenceCount > 0).length;
  const observationOnlyCount = records.length - evidenceBoundCount;
  const normalizedTechnologyQuery = technologyQuery.trim().toLowerCase();
  const categoryRank: Record<TechnologyCategory, number> = {
    server: 0,
    runtime: 1,
    framework: 2,
    library: 3,
    platform: 4,
    application: 5,
    signal: 6,
    other: 7,
  };
  const filteredTechnologyRecords = records
    .filter((record) => {
      if (technologyCategoryFilter !== "all" && record.category !== technologyCategoryFilter) return false;
      if (technologyEvidenceFilter === "bound" && record.evidenceCount < 1) return false;
      if (technologyEvidenceFilter === "observation" && record.evidenceCount > 0) return false;
      if (!normalizedTechnologyQuery) return true;
      const haystack = [
        record.name,
        technologyNameLabel(record.name, L),
        record.version,
        record.category,
        record.sources.join(" "),
        record.endpoints.join(" "),
        record.rawValues.join(" "),
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(normalizedTechnologyQuery);
    })
    .sort((left, right) => {
      const result =
        technologySortKey === "name"
          ? compareText(technologyNameLabel(left.name, L), technologyNameLabel(right.name, L), technologySortDirection)
          : technologySortKey === "version"
            ? compareText(left.version || "", right.version || "", technologySortDirection)
            : technologySortKey === "category"
              ? compareNumber(categoryRank[left.category], categoryRank[right.category], technologySortDirection)
              : technologySortKey === "endpoints"
                ? compareNumber(left.endpoints.length, right.endpoints.length, technologySortDirection)
                : technologySortKey === "evidence"
                  ? compareNumber(left.evidenceCount, right.evidenceCount, technologySortDirection)
                  : compareNumber(left.confidence, right.confidence, technologySortDirection);
      return result || compareText(left.name, right.name, "asc") || compareText(left.version, right.version, "asc");
    });
  const safeTechnologyPage = Math.min(
    technologyPage,
    Math.max(1, Math.ceil(filteredTechnologyRecords.length / technologyPageSize)),
  );
  const visibleTechnologyRecords = filteredTechnologyRecords.slice(
    (safeTechnologyPage - 1) * technologyPageSize,
    safeTechnologyPage * technologyPageSize,
  );
  const groups = categoryOrder
    .map((category) => ({
      category,
      records: visibleTechnologyRecords.filter((record) => record.category === category),
    }))
    .filter((group) => group.records.length > 0);
  return (
    <div className="technology-inventory" role="region" aria-label={L("generated.technologyInventory")}>
      <div className="technology-inventory-summary">
        <div className="technology-inventory-summary-copy">
          <strong>{L("generated.technologyInventory")}</strong>
          <span className="muted">
            {L("generated.technologyVisibleSummary", {
              value1: filteredTechnologyRecords.length,
              value2: records.length,
            })}
          </span>
        </div>
        <div className="technology-inventory-summary-metrics">
          <Badge tone={confidenceTone(evidenceBoundCount > 0, 1)}>
            {L("generated.technologyEvidenceBound")}: {evidenceBoundCount}
          </Badge>
          {observationOnlyCount ? (
            <Badge tone="warn">
              {L("generated.technologyObservationOnly")}: {observationOnlyCount}
            </Badge>
          ) : null}
        </div>
      </div>
      <div className="technology-inventory-controls" role="search">
        <Input
          allowClear
          prefix={<SearchOutlined />}
          value={technologyQuery}
          onChange={(event) => setTechnologyQuery(event.target.value)}
          placeholder={L("generated.searchTechnologyObservations")}
          aria-label={L("generated.searchTechnologyObservations")}
        />
        <Select
          value={technologyCategoryFilter}
          onChange={(value) => setTechnologyCategoryFilter(value)}
          options={[
            { value: "all", label: L("generated.allTechnologyCategories") },
            ...categoryOrder.map((category) => ({
              value: category,
              label: L(TECHNOLOGY_CATEGORY_KEYS[category]),
            })),
          ]}
          aria-label={L("generated.technologyCategoryFilter")}
        />
        <Select
          value={technologyEvidenceFilter}
          onChange={(value) => setTechnologyEvidenceFilter(value)}
          options={[
            { value: "all", label: L("generated.allEvidenceStates") },
            { value: "bound", label: L("generated.technologyEvidenceBound") },
            { value: "observation", label: L("generated.technologyObservationOnly") },
          ]}
          aria-label={L("generated.technologyEvidenceFilter")}
        />
        <Select
          value={technologySortKey}
          onChange={(value) => setTechnologySortKey(value)}
          options={[
            { value: "category", label: L("generated.sortByCategory") },
            { value: "name", label: L("generated.sortByName") },
            { value: "version", label: L("generated.sortByVersion") },
            { value: "endpoints", label: L("generated.sortByObservedEndpoints") },
            { value: "evidence", label: L("generated.sortByEvidence") },
            { value: "confidence", label: L("generated.sortByConfidence") },
          ]}
          aria-label={L("generated.technologySortBy")}
        />
        <Button
          type="text"
          className="asset-sort-button"
          onClick={() => setTechnologySortDirection((current) => current === "asc" ? "desc" : "asc")}
          icon={technologySortDirection === "asc" ? <ArrowUpOutlined /> : <ArrowDownOutlined />}
          title={technologySortDirection === "asc" ? L("generated.sortAscending") : L("generated.sortDescending")}
          aria-label={technologySortDirection === "asc" ? L("generated.sortAscending") : L("generated.sortDescending")}
        >
          {technologySortDirection === "asc" ? L("generated.ascending") : L("generated.descending")}
        </Button>
      </div>
      <div className="technology-inventory-groups">
        {groups.map((group) => (
          <section className="technology-inventory-group" key={group.category}>
            <div className="technology-inventory-group-head">
              <div>
                <strong>{L(TECHNOLOGY_CATEGORY_KEYS[group.category])}</strong>
                <span className="muted">
                  {L("generated.technologyGroupCount", { count: group.records.length })}
                </span>
              </div>
              <Badge tone={group.category === "signal" ? "warn" : "neutral"}>
                {L(TECHNOLOGY_CATEGORY_KEYS[group.category])}
              </Badge>
            </div>
            <div className="technology-inventory-items">
              {group.records.map((record) => {
                const confidenceTone =
                  !record.evidenceCount ? "neutral" : record.confidence >= 0.8 ? "ok" : "warn";
                return (
                  <article className="technology-inventory-item" key={`${record.name}:${record.version}`}>
                    <div className="technology-inventory-item-main">
                      <Tooltip
                        title={
                          record.rawValues.length ? (
                            <div className="technology-tooltip">
                              <strong>{L("generated.technologyRawValue")}</strong>
                              {record.rawValues.map((value) => <span key={value}>{value}</span>)}
                            </div>
                          ) : null
                        }
                      >
                        <strong title={record.name}>{technologyNameLabel(record.name, L)}</strong>
                      </Tooltip>
                      <div className="technology-inventory-item-subline">
                        {record.version ? (
                          <span className="technology-inventory-version">
                            {record.category === "signal" ? record.version : `v${record.version}`}
                          </span>
                        ) : (
                          <span className="muted">{L("generated.technologyNoVersion")}</span>
                        )}
                        <Tooltip
                          title={
                            record.endpoints.length ? (
                              <div className="technology-tooltip">
                                {record.endpoints.map((endpoint) => <span key={endpoint}>{endpoint}</span>)}
                              </div>
                            ) : null
                          }
                        >
                          <span className="technology-inventory-endpoints">
                            {L("generated.observedEndpoints")}: {record.endpoints.length}
                          </span>
                        </Tooltip>
                      </div>
                    </div>
                    <div className="technology-inventory-item-sources">
                      <span className="technology-inventory-field-label">{L("generated.source.b05b721c")}</span>
                      <div className="technology-source-list">
                        {record.sources.length
                          ? record.sources.map((source) => (
                              <Badge key={source} tone="neutral">
                                {technologySourceLabel(source, L)}
                              </Badge>
                            ))
                          : <span className="muted">{L("generated.unknown")}</span>}
                      </div>
                    </div>
                    <div className="technology-inventory-item-evidence">
                      <div className="technology-inventory-evidence-head">
                        <span className="technology-inventory-field-label">{L("generated.evidence")}</span>
                        {record.evidenceCount ? (
                          <Badge tone={confidenceTone}>{Math.round(record.confidence * 100)}%</Badge>
                        ) : (
                          <Badge tone="warn">{L("generated.technologyObservationOnly")}</Badge>
                        )}
                      </div>
                      {record.evidenceCount ? (
                        <Tooltip
                          title={
                            <div className="technology-tooltip">
                              {record.evidenceRefs.map((reference) => <span key={reference}>{reference}</span>)}
                            </div>
                          }
                        >
                          <span className="technology-inventory-evidence-count">
                            {L("generated.technologyEvidenceRefs")}: {record.evidenceCount}
                          </span>
                        </Tooltip>
                      ) : (
                        <span className="muted">{L("generated.technologyEvidencePending")}</span>
                      )}
                    </div>
                    {(() => {
                      const cves =
                        cveIndex?.get(
                          `${record.name.toLowerCase()}:${normalizeTechnologyVersion(record.version)}`,
                        ) || [];
                      // The exposure state is always stated, never implied: a
                      // component with no version can never show vulnerabilities,
                      // and a version that matched nothing says so.  Otherwise a
                      // reader cannot tell "no data" from "nothing found".
                      return (
                        <div className="technology-inventory-item-cve">
                          <span className="technology-inventory-field-label">
                            {L("generated.knownVulnerabilities")}
                          </span>
                          {!record.version ? (
                            <span className="technology-cve-state unknown">
                              {L("asmDepth.cveVersionUnknown")}
                            </span>
                          ) : cves.length ? (
                            <div className="technology-cve-list">
                              {cves.slice(0, 4).map((cve) => (
                                <Badge key={cve.cve_id} tone={severityTone(cve.severity)}>
                                  {cve.cve_id}
                                </Badge>
                              ))}
                              {cves.length > 4 ? (
                                <span className="muted">
                                  {L("generated.knownVulnerabilitiesMore", { count: cves.length - 4 })}
                                </span>
                              ) : null}
                            </div>
                          ) : (
                            <span className="technology-cve-state none">
                              {L("asmDepth.cveNoneMatched")}
                            </span>
                          )}
                        </div>
                      );
                    })()}
                  </article>
                );
              })}
            </div>
          </section>
        ))}
      </div>
      {filteredTechnologyRecords.length > 1 ? (
        <Pagination
          className="technology-inventory-pagination"
          current={safeTechnologyPage}
          pageSize={technologyPageSize}
          total={filteredTechnologyRecords.length}
          onChange={setTechnologyPage}
          onShowSizeChange={() => setTechnologyPage(1)}
          pageSizeOptions={[6, 12, 24]}
          showSizeChanger={filteredTechnologyRecords.length > TECHNOLOGY_PAGE_SIZE}
          hideOnSinglePage={false}
          showTotal={(total, range) => `${range[0]}-${range[1]} / ${total}`}
        />
      ) : null}
    </div>
  );
}

export function AssetsPage({
  L,
  t,
  engagementId,
  assets,
  assetGraph,
  selectedAssetIds,
  webAssessment,
  flowState,
  lastWebProbe,
  hostRuns,
  notice,
  assetForm,
  setAssetForm,
  onRefresh,
  onOpenHost,
  onOpenReports,
  runAction,
  toggleAsset,
  selectAssets,
  runPassiveDiscovery,
  approveSelectedAssets,
  rejectSelectedAssets,
  approveAllCandidates,
  approveAsset,
  rejectAsset,
  probeAsset,
  runWebSurfaceProbe,
  prepareHostRuns,
  ingestCandidateAsset,
  selectedMissionId,
  onSelectMission,
  onSelectEngagement,
}: {
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
  t: (key: string) => string;
  engagementId: string | null;
  assets: Asset[];
  assetGraph: AssetGraphResponse | null;
  selectedAssetIds: string[];
  webAssessment: WebAssessmentResponse | null;
  flowState: FlowStateResponse | null;
  lastWebProbe: WebSurfaceProbeResponse | null;
  hostRuns: HostRunRecord[];
  notice: string;
  assetForm: AssetFormState;
  setAssetForm: Dispatch<SetStateAction<AssetFormState>>;
  onRefresh: () => void;
  onOpenHost: () => void;
  onOpenReports: () => void;
  runAction: RunAction;
  toggleAsset: (assetId: string) => void;
  selectAssets: (assetIds: string[]) => void;
  runPassiveDiscovery: () => Promise<unknown> | unknown;
  approveSelectedAssets: () => Promise<boolean>;
  rejectSelectedAssets: () => Promise<unknown> | unknown;
  approveAllCandidates: (assetIds: string[]) => Promise<unknown> | unknown;
  approveAsset: (assetId: string) => Promise<unknown> | unknown;
  rejectAsset: (assetId: string) => Promise<unknown> | unknown;
  probeAsset: (assetId: string) => Promise<unknown> | unknown;
  runWebSurfaceProbe: () => Promise<unknown> | unknown;
  prepareHostRuns: (assetIds?: string[], findingIds?: string[]) => Promise<unknown> | unknown;
  ingestCandidateAsset: () => Promise<unknown> | unknown;
  selectedMissionId: string;
  onSelectMission: (mission: { mission_id: string; mission_type: string; title: string; engagement_id?: string; primary_conversation_id?: string }) => void;
  onSelectEngagement: (engagementId: string) => void;
}) {
  // Mapping-depth read model (what was measured, how deep, which claims are
  // still open).  Fetched once here so the depth panel and the technology
  // inventory read the same data instead of two cards disagreeing.
  const [asmDepth, setAsmDepth] = useState<AsmDepthViewResponse | null>(null);
  const [asmDepthError, setAsmDepthError] = useState("");
  const [asmDepthLoading, setAsmDepthLoading] = useState(false);
  const asmDepthToken = `${webAssessment?.updated_at || ""}:${lastWebProbe?.run.run_id || ""}:${flowState?.current_phase || ""}`;
  useEffect(() => {
    if (!engagementId) {
      setAsmDepth(null);
      return;
    }
    let active = true;
    setAsmDepthLoading(true);
    setAsmDepthError("");
    api
      .asmDepth(engagementId)
      .then((payload) => {
        if (active) setAsmDepth(payload as AsmDepthViewResponse);
      })
      .catch(() => {
        if (active) {
          setAsmDepth(null);
          setAsmDepthError(L("asmDepth.loadFailed"));
        }
      })
      .finally(() => {
        if (active) setAsmDepthLoading(false);
      });
    return () => {
      active = false;
    };
  }, [engagementId, asmDepthToken, L]);
  const candidateCount = assets.filter((asset) => asset.status === "candidate").length;
  const approvedCount = assets.filter((asset) => asset.status === "approved" || Boolean(asset.approved_at)).length;
  const selectedAssets = assets.filter((asset) => selectedAssetIds.includes(asset.asset_id));
  const selectedApprovedCount = selectedAssets.filter((asset) => asset.status === "approved" || Boolean(asset.approved_at)).length;
  const selectedAllApproved = Boolean(selectedAssetIds.length && selectedApprovedCount === selectedAssetIds.length);
  const selectedHostRuns = hostRuns.filter((run) => selectedAssetIds.includes(run.handoff.target.asset_id));
  const findingCount = webAssessment?.candidate_findings?.length || 0;
  const latestProbeFailureCount = lastWebProbe?.run.command_failures.length || 0;
  const latestProbeCommandCount = lastWebProbe?.run.command_results.length || 0;
  const latestProbeFailedTools = Array.from(
    new Set((lastWebProbe?.run.command_failures || []).map((failure) => failure.tool_name).filter(Boolean)),
  );
  const latestProbeAllFailed = Boolean(
    latestProbeCommandCount && latestProbeFailureCount >= latestProbeCommandCount,
  );
  const wafCdnSummary = `${L("generated.waf")}: ${observedLabel(webAssessment?.web_surface?.waf, L)} · ${
    L("generated.cdn")
  }: ${observedLabel(webAssessment?.web_surface?.cdn, L)}`;
  const discoverySourceSummary = (() => {
    const counts: Record<string, number> = {};
    for (const asset of assets) {
      for (const source of asset.sources || []) {
        const key = String(source.source_type || "unknown");
        counts[key] = (counts[key] || 0) + 1;
      }
    }
    return Object.entries(counts)
      .sort((a, b) => b[1] - a[1])
      .map(([type, count]) => `${sourceTypeLabel(type, L)}(${count})`)
      .join(" · ");
  })();
  const handoffReadyAssetIds = new Set(flowState?.handoff_ready_asset_ids || []);
  const selectedHandoffReadyAssetIds = selectedAssetIds.filter((assetId) => handoffReadyAssetIds.has(assetId));
  const hostRunAssetIds = new Set(selectedHostRuns.map((run) => run.handoff.target.asset_id));
  const handoffTargetsWithoutRun = selectedHandoffReadyAssetIds.filter((assetId) => !hostRunAssetIds.has(assetId));
  const flowStepsById = new Map((flowState?.steps || []).map((step) => [step.step_id, step]));
  const stageSteps = [
    { id: "engagement_scope", label: L("phase.scope_confirmation") },
    { id: "asset_discovery", label: L("generated.assetDiscovery") },
    { id: "asset_review", label: L("generated.assetReview") },
    { id: "web_surface", label: L("generated.webSurface") },
    { id: "web_candidates", label: L("generated.webSecurityCandidates") },
    { id: "stage1_summary", label: L("generated.evidenceSummary") },
    { id: "stage2_handoff", label: L("generated.hostHandoff") },
    { id: "host_runs", label: L("generated.hostRuns.78b20f45") },
  ].map(({ id, label }) => {
    const status = flowStepsById.get(id)?.status || "pending";
    return { id, label, done: status === "done", active: ["active", "ready"].includes(status) };
  });
  const assessedAssetIds = webAssessment?.asset_ids || [];
  const attemptedAssetIds = webAssessment?.attempted_asset_ids || [];
  const unassessedAssetIds =
    attemptedAssetIds.length || assessedAssetIds.length
      ? assets
          .filter(
            (asset) =>
              (asset.status === "approved" || Boolean(asset.approved_at)) &&
              asset.asset_type !== "ip" &&
              asset.asset_type !== "service",
          )
          .map((asset) => asset.asset_id)
          .filter(
            (assetId) =>
              !assessedAssetIds.includes(assetId) && !attemptedAssetIds.includes(assetId),
          )
      : flowState?.web_coverage_missing_asset_ids?.length
        ? flowState.web_coverage_missing_asset_ids
        : [];
  const stage1Coverage: Record<string, unknown> = {
    approved_asset_count: approvedCount,
    assessed_asset_count: assessedAssetIds.length,
    assessed_asset_ids: assessedAssetIds,
    unassessed_asset_ids: unassessedAssetIds,
    coverage_status: !assessedAssetIds.length ? "empty" : unassessedAssetIds.length ? "partial" : "complete",
    url_count: webAssessment?.web_surface?.urls?.length || 0,
    observed_path_count: webAssessment?.web_surface?.observed_paths?.length || 0,
    api_endpoint_count: webAssessment?.web_surface?.api_endpoints?.length || 0,
    service_observation_count: webAssessment?.web_surface?.service_observations?.length || 0,
    candidate_finding_count: findingCount,
    coverage_items: webAssessment?.coverage || [],
  };
  const workerFailures = (lastWebProbe?.run.worker_reports || [])
    .filter((worker) => ["failed", "blocked", "deferred"].includes(worker.status))
    .map((worker) => ({ ...worker }));
  const [recommendations, setRecommendations] = useState<Stage1RecommendationItem[]>([]);
  // One source for the level this screen shows.  The mapping agent's own priority wins when it
  // recorded one; everything else falls back to the platform's rule *and says so* (C.46).  The
  // badge, the filter, the sort, the bucket counts and the detail panel all read this, so the
  // list cannot disagree with its own column.
  const modelPriorityByAsset = new Map(
    recommendations.filter((item) => item.source === "model").map((item) => [item.asset_id, item]),
  );
  const attentionLevelOf = (asset: Asset): AttentionLevel => {
    const decided = modelPriorityByAsset.get(asset.asset_id);
    return (decided?.attention_level as AttentionLevel) || attentionLevel(assetAttentionScore(asset));
  };
  // Sorting compares one number per row: the model's level when it decided, the rule's score
  // otherwise.  Reading the rule score for a row the model decided would put the column and the
  // sort order in different orders.
  const attentionRankOf = (asset: Asset): number => {
    const decided = modelPriorityByAsset.get(asset.asset_id);
    if (!decided) return assetAttentionScore(asset);
    return decided.attention_level === "high" ? 4 : decided.attention_level === "mid" ? 2 : 0;
  };
  useEffect(() => {
    if (!engagementId) {
      setRecommendations([]);
      return;
    }
    let cancelled = false;
    (api.stage1Recommendations(engagementId) as Promise<{ recommendations?: Stage1RecommendationItem[] }>)
      .then((payload) => {
        if (!cancelled && payload && Array.isArray(payload.recommendations)) {
          setRecommendations(payload.recommendations);
        }
      })
      .catch(() => {
        if (!cancelled) setRecommendations([]);
      });
    return () => {
      cancelled = true;
    };
  }, [engagementId, assets.length, webAssessment?.web_surface?.service_observations?.length]);
  const riskBuckets = { low: 0, mid: 0, high: 0 };
  const riskFlagCounts: Record<string, number> = {};
  let firstPartyCount = 0;
  let thirdPartyCount = 0;
  let unknownOwnershipCount = 0;
  const observations = webAssessment?.web_surface?.service_observations || [];
  const technologyRecords = buildTechnologyRecords(
    observations,
    webAssessment?.web_surface?.technologies || [],
  );
  // Known-vulnerability index: one CVE list shared by the mapping-depth panel
  // and the technology inventory, so "which version is affected" is answered in
  // the same place the technology is listed instead of in a separate card.
  const cveIndex = useMemo(() => {
    const index = new Map<string, AsmDepthExposureView[]>();
    for (const row of asmDepth?.exposure || []) {
      const key = `${canonicalTechnologyName(row.component).toLowerCase()}:${normalizeTechnologyVersion(row.version)}`;
      index.set(key, [...(index.get(key) || []), row]);
    }
    return index;
  }, [asmDepth]);
  const liveCountByAsset = new Map<string, number>();
  for (const observation of observations) {
    const host = String(observation.host || "").toLowerCase();
    for (const asset of assets) {
      const value = asset.value.toLowerCase();
      if (value === host || value.endsWith(`.${host}`)) {
        liveCountByAsset.set(asset.asset_id, (liveCountByAsset.get(asset.asset_id) || 0) + 1);
      }
    }
  }
  const typeCounts: Record<string, number> = {};
  for (const asset of assets) {
    riskBuckets[attentionLevelOf(asset)] += 1;
    for (const flag of asset.risk_flags || []) {
      riskFlagCounts[flag] = (riskFlagCounts[flag] || 0) + 1;
    }
    if ((asset.risk_flags || []).some((flag) => flag.includes("first_party"))) firstPartyCount += 1;
    if ((asset.risk_flags || []).some((flag) => flag.includes("third_party"))) thirdPartyCount += 1;
    // "Not assessed" is its own thing (C.57): `unknown` is the default nobody recorded, while
    // `low` is a recorded judgement with weak confidence.  Counting both as "unknown" told the
    // operator that a weak assessment had not been made.
    if (!asset.ownership_confidence || asset.ownership_confidence === "unknown") {
      unknownOwnershipCount += 1;
    }
    typeCounts[asset.asset_type] = (typeCounts[asset.asset_type] || 0) + 1;
  }
  const scoredAssets = assets
    .map((asset) => ({
      asset,
      score: attentionRankOf(asset),
      live: liveCountByAsset.get(asset.asset_id) || 0,
    }))
    .sort((a, b) => b.score - a.score || b.live - a.live || a.asset.value.localeCompare(b.asset.value));
  const topAttention = scoredAssets.slice(0, 8);
  const liveWebTargetCount = new Set(observations.map((observation) => observation.host || observation.url || "")).size;
  const riskTotal = Math.max(1, assets.length);
  const [expandedAssetIds, setExpandedAssetIds] = useState<string[]>([]);
  const toggleExpanded = (assetId: string) =>
    setExpandedAssetIds((current) =>
      current.includes(assetId) ? current.filter((item) => item !== assetId) : [...current, assetId],
    );
  const candidateIds = assets.filter((asset) => asset.status === "candidate").map((asset) => asset.asset_id);
  const assetReviewActive = Boolean(stageSteps.find((step) => step.id === "asset_review")?.active);
  const [attentionFilter, setAttentionFilter] = useState<"all" | AttentionLevel>("all");
  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [assetTypeFilter, setAssetTypeFilter] = useState<string>("all");
  const [assetQuery, setAssetQuery] = useState("");
  const [assetSortKey, setAssetSortKey] = useState<AssetSortKey>("attention");
  const [assetSortDirection, setAssetSortDirection] = useState<SortDirection>("desc");
  const [assetPage, setAssetPage] = useState(1);
  const [assetPageSize, setAssetPageSize] = useState(25);
  const ASSET_PAGE_SIZE = assetPageSize;
  useEffect(() => {
    setAssetPage(1);
  }, [attentionFilter, statusFilter, assetTypeFilter, assetQuery, assetSortKey, assetSortDirection, assetPageSize, assets.length]);
  const normalizedAssetQuery = assetQuery.trim().toLowerCase();
  const statusRank: Record<string, number> = {
    candidate: 0,
    approved: 1,
    active: 2,
    stage2_ready: 3,
    rejected: 4,
  };
  const coverageRank: Record<string, number> = {
    live: 0,
    assessed: 1,
    probing: 2,
    waf_blocked: 3,
    no_response: 4,
    uncovered: 5,
  };
  const filteredAssets = assets
    .filter((asset) => {
      if (attentionFilter !== "all" && attentionLevelOf(asset) !== attentionFilter) {
        return false;
      }
      if (statusFilter !== "all" && effectiveAssetStatus(asset) !== statusFilter) {
        return false;
      }
      if (assetTypeFilter !== "all" && asset.asset_type !== assetTypeFilter) {
        return false;
      }
      if (!normalizedAssetQuery) return true;
      const haystack = [
        asset.value,
        asset.asset_type,
        assetTypeLabel(asset.asset_type, L),
        effectiveAssetStatus(asset),
        asset.ownership_confidence,
        asset.risk_flags?.join(" "),
        asset.sources?.map((source) => source.source_type || source.source_id).join(" "),
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return haystack.includes(normalizedAssetQuery);
    })
    .sort((left, right) => {
      const result =
        assetSortKey === "value"
          ? compareText(left.value, right.value, assetSortDirection)
          : assetSortKey === "type"
            ? compareText(assetTypeLabel(left.asset_type, L), assetTypeLabel(right.asset_type, L), assetSortDirection)
            : assetSortKey === "status"
              ? compareNumber(statusRank[effectiveAssetStatus(left)] ?? 99, statusRank[effectiveAssetStatus(right)] ?? 99, assetSortDirection)
              : assetSortKey === "attention"
                ? compareNumber(attentionRankOf(left), attentionRankOf(right), assetSortDirection)
                : assetSortKey === "coverage"
                  ? compareNumber(coverageRank[left.web_coverage || "uncovered"] ?? 99, coverageRank[right.web_coverage || "uncovered"] ?? 99, assetSortDirection)
                  : assetSortKey === "ownership"
                    ? compareText(left.ownership_confidence || "", right.ownership_confidence || "", assetSortDirection)
                    : compareNumber(left.sources?.length || 0, right.sources?.length || 0, assetSortDirection);
      return result || compareText(left.value, right.value, "asc");
    });
  const safeAssetPage = Math.min(assetPage, Math.max(1, Math.ceil(filteredAssets.length / ASSET_PAGE_SIZE)));
  const visibleAssets = filteredAssets.slice((safeAssetPage - 1) * ASSET_PAGE_SIZE, safeAssetPage * ASSET_PAGE_SIZE);
  const filteredAssetIds = filteredAssets.map((asset) => asset.asset_id);
  const allFilteredSelected = Boolean(
    filteredAssetIds.length && filteredAssetIds.every((assetId) => selectedAssetIds.includes(assetId)),
  );
  const someFilteredSelected = filteredAssetIds.some((assetId) => selectedAssetIds.includes(assetId));
  const handleAssetSort = (sortKey: AssetSortKey) => {
    if (sortKey === assetSortKey) {
      setAssetSortDirection((current) => current === "asc" ? "desc" : "asc");
    } else {
      setAssetSortKey(sortKey);
      setAssetSortDirection(sortKey === "attention" ? "desc" : "asc");
    }
    setAssetPage(1);
  };
  const [graphHops, setGraphHops] = useState(2);
  const [graphExpanding, setGraphExpanding] = useState(false);
  const [graphExpand, setGraphExpand] = useState<{ nodes: GraphExpandNode[]; edges: GraphExpandEdge[] } | null>(null);
  const [graphExpandError, setGraphExpandError] = useState("");
  // The mirror holds service nodes that carry no readable property of their own; the asset
  // graph above already knows them by host:port, so the expanded chip resolves the id against
  // it instead of showing the service id.
  const graphLabelById = new Map(
    (assetGraph?.nodes || []).map((node) => [node.node_id, humanServiceLabel(node.label)]),
  );
  const [testIdentities, setTestIdentities] = useState<TestIdentityRow[]>([]);
  const [identityForm, setIdentityForm] = useState({
    label: "",
    kind: "login",
    target: "",
    username: "",
    secret: "",
    notes: "",
  });
  const [identityBusy, setIdentityBusy] = useState(false);
  const [runAnalytics, setRunAnalytics] = useState<RunAnalyticsPayload | null>(null);
  const handleDeepTestFinding = (findingId: string) => {
    if (!findingId) return;
    const finding = (webAssessment?.candidate_findings || []).find((item) => item.finding_id === findingId);
    const bindingAssetId = String(finding?.evidence_refs?.[0]?.target_binding?.asset_id || "");
    const assetIds = bindingAssetId
      ? [bindingAssetId]
      : selectedAssetIds.length
        ? selectedAssetIds
        : handoffTargetsWithoutRun;
    runAction(() => prepareHostRuns(assetIds, [findingId]), L("generated.createHostPentestFailed"));
  };
  const loadTestIdentities = async () => {
    if (!engagementId) return;
    try {
      const payload = (await api.listTestIdentities(engagementId)) as { identities?: TestIdentityRow[] };
      setTestIdentities(payload.identities || []);
    } catch {
      setTestIdentities([]);
    }
  };
  const loadRunAnalytics = async () => {
    if (!engagementId) return;
    try {
      // Stage 1's page shows Stage 1's run statistics.  This call used to omit the stage, so
      // the backend merged every phase and the mapping page reported the deep-test workers'
      // tasks, tokens and failures as if the mapping pass had spent them.
      const payload = (await api.engagementAnalytics(engagementId, "stage1_asm")) as RunAnalyticsPayload;
      setRunAnalytics(payload);
    } catch {
      setRunAnalytics(null);
    }
  };
  useEffect(() => {
    void loadTestIdentities();
    void loadRunAnalytics();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [engagementId]);
  const addTestIdentity = async () => {
    if (!engagementId || !identityForm.label.trim()) return;
    setIdentityBusy(true);
    try {
      await api.createTestIdentity(engagementId, { ...identityForm, actor_id: "operator" });
      setIdentityForm({ label: "", kind: "login", target: "", username: "", secret: "", notes: "" });
      await loadTestIdentities();
    } finally {
      setIdentityBusy(false);
    }
  };
  const revokeTestIdentity = (identityId: string) =>
    runAction(async () => {
      if (!engagementId) return;
      await api.revokeTestIdentity(engagementId, identityId);
      await loadTestIdentities();
    }, L("generated.revokeTestIdentityFailed"));
  const runGraphExpand = async () => {
    if (!engagementId) {
      return;
    }
    const sourceIds = selectedAssetIds.length
      ? selectedAssetIds
      : recommendations.slice(0, 20).map((recommendation) => recommendation.asset_id);
    if (!sourceIds.length) {
      setGraphExpandError(L("generated.graphExpandSelectFirst"));
      return;
    }
    setGraphExpanding(true);
    setGraphExpandError("");
    try {
      const payload = (await api.attackGraphExpand(engagementId, {
        asset_ids: sourceIds,
        max_hops: graphHops,
        actor_id: "operator",
      })) as { nodes?: GraphExpandNode[]; edges?: GraphExpandEdge[] };
      setGraphExpand({ nodes: payload.nodes || [], edges: payload.edges || [] });
    } catch (error) {
      setGraphExpand(null);
      setGraphExpandError(String((error as Error)?.message || error));
    } finally {
      setGraphExpanding(false);
    }
  };
  const [correlations, setCorrelations] = useState<{
    clusters: Stage1ClusterItem[];
    candidate_paths: Stage1PathItem[];
    attack_paths: Stage1AttackPathView[];
  } | null>(null);
  useEffect(() => {
    if (!engagementId) {
      setCorrelations(null);
      return;
    }
    let cancelled = false;
    (api.stage1Correlations(engagementId) as Promise<{
      clusters?: Stage1ClusterItem[];
      candidate_paths?: Stage1PathItem[];
      attack_paths?: Stage1AttackPathView[];
    }>)
      .then((payload) => {
        if (!cancelled) {
          setCorrelations({
            clusters: payload.clusters || [],
            candidate_paths: payload.candidate_paths || [],
            attack_paths: payload.attack_paths || [],
          });
        }
      })
      .catch(() => {
        if (!cancelled) setCorrelations(null);
      });
    return () => {
      cancelled = true;
    };
  }, [engagementId, assets.length, webAssessment?.web_surface?.service_observations?.length]);

  // Correlation panel: clusters / candidate paths / attack paths are each a
  // real list, so each gets the same treatment as the other inventories --
  // a count in the header, filters, and pagination -- instead of rendering every
  // row unconditionally.
  const CORRELATION_PAGE_SIZE = 6;
  const ATTACK_PATH_PAGE_SIZE = 3;
  const [clusterTypeFilter, setClusterTypeFilter] = useState<string>("all");
  const [clusterPage, setClusterPage] = useState(1);
  const [candidatePathFilter, setCandidatePathFilter] = useState<"all" | AttentionLevel>("all");
  const [candidatePathQuery, setCandidatePathQuery] = useState("");
  const [candidatePathPage, setCandidatePathPage] = useState(1);
  const [attackPathPriorityFilter, setAttackPathPriorityFilter] = useState<string>("all");
  const [attackPathPage, setAttackPathPage] = useState(1);
  const clusterTypes = useMemo(
    () => Array.from(new Set((correlations?.clusters || []).map((cluster) => cluster.cluster_type))).sort(),
    [correlations],
  );
  const filteredClusters = useMemo(
    () =>
      (correlations?.clusters || []).filter(
        (cluster) => clusterTypeFilter === "all" || cluster.cluster_type === clusterTypeFilter,
      ),
    [correlations, clusterTypeFilter],
  );
  const pagedClusters = filteredClusters.slice(
    (clusterPage - 1) * CORRELATION_PAGE_SIZE,
    clusterPage * CORRELATION_PAGE_SIZE,
  );
  const filteredCandidatePaths = useMemo(() => {
    const query = candidatePathQuery.trim().toLowerCase();
    return (correlations?.candidate_paths || []).filter((path) => {
      if (candidatePathFilter !== "all" && attentionLevel(path.attention_score) !== candidatePathFilter) {
        return false;
      }
      if (!query) return true;
      return [path.asset_value, path.url, path.channel_type, path.validation_tool, path.gate]
        .join(" ")
        .toLowerCase()
        .includes(query);
    });
  }, [correlations, candidatePathFilter, candidatePathQuery]);
  const pagedCandidatePaths = filteredCandidatePaths.slice(
    (candidatePathPage - 1) * CORRELATION_PAGE_SIZE,
    candidatePathPage * CORRELATION_PAGE_SIZE,
  );
  const attackPathPriorities = useMemo(
    () =>
      Array.from(new Set((correlations?.attack_paths || []).map((path) => path.priority))).sort(),
    [correlations],
  );
  const filteredAttackPaths = useMemo(
    () =>
      (correlations?.attack_paths || []).filter(
        (path) => attackPathPriorityFilter === "all" || path.priority === attackPathPriorityFilter,
      ),
    [correlations, attackPathPriorityFilter],
  );
  const pagedAttackPaths = filteredAttackPaths.slice(
    (attackPathPage - 1) * ATTACK_PATH_PAGE_SIZE,
    attackPathPage * ATTACK_PATH_PAGE_SIZE,
  );
  useEffect(() => {
    setClusterPage(1);
  }, [clusterTypeFilter, correlations?.clusters.length]);
  useEffect(() => {
    setCandidatePathPage(1);
  }, [candidatePathFilter, candidatePathQuery, correlations?.candidate_paths.length]);
  useEffect(() => {
    setAttackPathPage(1);
  }, [attackPathPriorityFilter, correlations?.attack_paths.length]);
  const coverageCounts = {
    live: 0,
    no_response: 0,
    waf_blocked: 0,
    uncovered: 0,
    assessed: 0,
    probing: 0,
  };
  for (const asset of assets) {
    if (asset.status !== "approved") {
      continue;
    }
    const status = asset.web_coverage || "uncovered";
    if (status in coverageCounts) {
      coverageCounts[status as keyof typeof coverageCounts] += 1;
    }
  }
  // The flow state also carries a ready-made coverage sentence, composed by the platform in
  // English shorthand ("live 1 / no_response 0 / ...").  It was rendered as the whole line on a
  // Chinese screen; the counts are the fact and the sentence is this screen's job.
  const coverageCountsFromApi = flowState?.web_coverage || {};
  const coverageSummary = L("generated.coverageSummary", {
    live: coverageCountsFromApi.live ?? coverageCounts.live,
    no_response: coverageCountsFromApi.no_response ?? coverageCounts.no_response,
    waf_blocked: coverageCountsFromApi.waf_blocked ?? coverageCounts.waf_blocked,
    uncovered: coverageCountsFromApi.uncovered ?? coverageCounts.uncovered,
    probing: coverageCountsFromApi.probing ?? coverageCounts.probing,
  });
  const discoveryWarnings = flowState?.discovery_warnings || [];

  return (
    <>
      <WorkspaceOverview
        eyebrow={L("generated.stage1Asm")}
        title={L("generated.assetsWebAttackSurface")}
        description={L("generated.inspectStage1AssetsRelationsOwnershipWebApiSurfaceAndFindingsSelect")}
        metrics={[
          { label: L("generated.assets"), value: String(assets.length) },
          { label: L("generated.candidates"), value: String(candidateCount) },
          { label: L("generated.approved.21391060"), value: String(approvedCount) },
          { label: L("generated.webFindings"), value: String(findingCount) },
          { label: L("generated.discoverySources"), value: discoverySourceSummary || "-" },
        ]}
        actions={<Button onClick={onRefresh}>{t("common.refresh")}</Button>}
      />

      {/* The idle status ("就绪。") used to fill a whole card-sized row above the task switcher.
          It is one line of status, so it reads as one line. */}
      {notice ? <p className="operation-feedback-banner span-12" role="status">{notice}</p> : null}

      <TaskScopeSwitcher
        selectedMissionId={selectedMissionId}
        onSelectMission={onSelectMission}
        missionTypes={["web_asset"]}
        selectedEngagementId={engagementId ?? undefined}
        onSelectEngagement={onSelectEngagement}
      />

      {latestProbeFailureCount ? (
        <Alert
          className="span-12"
          showIcon
          type={latestProbeAllFailed ? "error" : "warning"}
          title={
            latestProbeAllFailed
              ? L("generated.webSurfaceProbeProducedNoValidObservation")
              : L("generated.webSurfaceProbeCompletedWithReducedCoverage")
          }
          description={L("generated.webSurfaceProbeFailureSummary", {
            value1: latestProbeCommandCount - latestProbeFailureCount,
            value2: latestProbeFailureCount,
            value3: toolLabelList(latestProbeFailedTools, L) || "-",
          })}
        />
      ) : null}

      <Panel title={L("generated.stage1Flow")} eyebrow={L("generated.webAssetAgentEyebrow")} span="span-12">
        <div className="stage-step-strip">
          {stageSteps.map((step, index) => (
            <div className={`stage-step ${step.done ? "done" : ""} ${step.active ? "active" : ""}`} key={step.label}>
              <span>{step.done ? <CheckOutlined aria-label={L("generated.completed")} /> : index + 1}</span>
              <strong>{step.label}</strong>
            </div>
          ))}
        </div>
        <div className="pipeline-status-strip">
          <span>
            {L("generated.pipelinePhase")}: {flowPhaseLabel(flowState?.current_phase, L)}
          </span>
          <span>
            {L("generated.coverage")}: {coverageSummary}
          </span>
          {discoveryWarnings.length ? (
            <span className="pipeline-warning">
              {L("generated.discoveryWarnings")}: {discoveryWarnings.slice(0, 3).join("；")}
            </span>
          ) : null}
          {flowState?.blockers?.length ? (
            <span className="pipeline-warning">
              {L("generated.pipelineBlocker")}: {flowBlockerLabel(flowState.blockers[0], L, flowState.metrics)}
            </span>
          ) : null}
        </div>
      </Panel>

      {candidateCount > 0 ? (
        <Alert
          className="span-12"
          showIcon
          type={assetReviewActive ? "info" : "warning"}
          title={L("generated.assetMappingDoneAwaitingApproval", { value1: candidateCount })}
          description={L("generated.assetMappingDoneAwaitingApprovalDescription")}
          action={
            <Space wrap>
              <Button type="primary" onClick={() => runAction(() => approveAllCandidates(candidateIds), L("generated.approveAssetsFailed"))}>
                {L("generated.approveAllCandidates")}
              </Button>
              <Button onClick={onRefresh}>{t("common.refresh")}</Button>
            </Space>
          }
        />
      ) : null}

      <div className="asset-selection-bar span-12">
        <span className="muted">
          {L("generated.selectedAssetsCount", { value1: selectedAssetIds.length })}
        </span>
        {selectedAssetIds.length ? (
          <Button size="small" onClick={() => selectAssets([])}>
            {L("generated.clearSelection")}
          </Button>
        ) : null}
      </div>

      <Panel title={L("generated.assetGraph")} eyebrow={L("generated.relationsOwnership")} span="span-7">
        <AssetGraphViz graph={assetGraph} selectedAssetIds={selectedAssetIds} onToggleAsset={toggleAsset} />
      </Panel>

      <Panel title={L("generated.stage1Operations")} eyebrow={L("generated.webAssetAgentEyebrow")} span="span-5">
        <div className="soft-result-card stage-action-card">
          <strong>{stageActionTitle({ assets, selectedAssetIds, selectedApprovedCount, handoffReadyAssetCount: selectedHandoffReadyAssetIds.length, hostRuns: selectedHostRuns }, L)}</strong>
          <span>
            {L("ui.selectedAssets", { count: selectedAssetIds.length, approved: selectedApprovedCount })}
          </span>
          <span>{L("generated.hostReady")}: {selectedHandoffReadyAssetIds.length}</span>
          <span>{stageActionHint({ assets, selectedAssetIds, selectedApprovedCount, handoffReadyAssetCount: selectedHandoffReadyAssetIds.length, findingCount, hostRuns: selectedHostRuns }, L)}</span>
        </div>
        <div className="stage-primary-action">
          <span className="muted">{L("generated.letTheSupervisorContinueFromStateEvidenceKnowledgeSkillsAndToolObservations")}</span>
        </div>
        {/* The headline above names the next action ("审批选中资产" / "探测选中的资产") and used to
            point at buttons that live inside a collapsed section, so the operator read an
            instruction and saw no control.  The actions that act on the current selection sit
            here; the project-level reruns stay in the collapsed section. */}
        {selectedAssetIds.length ? (
          <Space wrap className="stage-selection-actions">
            <Button
              type="primary"
              disabled={selectedAllApproved}
              onClick={() =>
                runAction(async () => {
                  const approved = await approveSelectedAssets();
                  if (approved) onRefresh();
                }, L("generated.approveAndContinueFailed"))
              }
            >
              {L("generated.approveTargets")}
            </Button>
            <Button onClick={() => runAction(rejectSelectedAssets, L("generated.rejectAssetsFailed"))}>
              {L("generated.rejectSelected")}
            </Button>
            <Button
              disabled={!selectedAllApproved}
              onClick={() => runAction(runWebSurfaceProbe, L("generated.webSurfaceProbeFailed"))}
            >
              {L("generated.runWebProbeAgain")}
            </Button>
          </Space>
        ) : null}
        {!selectedAssetIds.length && handoffTargetsWithoutRun.length ? (
          <Space wrap className="stage-selection-actions">
            <Button
              type="primary"
              onClick={() => runAction(() => prepareHostRuns(handoffTargetsWithoutRun), L("generated.createHostPentestFailed"))}
            >
              {L("generated.previewHostHandoff")}
            </Button>
          </Space>
        ) : null}
        <AdvancedSection title={L("generated.otherStage1Actions")} className="compact-advanced">
          <Space wrap>
            <Button onClick={() => runAction(runPassiveDiscovery, L("generated.passiveDiscoveryFailed"))}>{L("generated.runDiscoveryAgain")}</Button>
            {selectedHostRuns.length ? <Button onClick={onOpenHost}>{L("generated.openHostPentest")}</Button> : null}
          </Space>
        </AdvancedSection>
        <AdvancedSection title={L("generated.addCandidateManually")} className="">
          <Form layout="vertical" component="div" className="settings-antd-form">
            <div className="form-grid two-col antd-form-grid">
              <Form.Item label={L("generated.type.169e5ba6")}>
                {/* The operator had to type the type and the risk flag by hand, with no way to
                    know which words the platform accepts. */}
                <Select
                  value={assetForm.assetType}
                  onChange={(value) => setAssetForm({ ...assetForm, assetType: value })}
                  placeholder={L("generated.type.169e5ba6")}
                  options={MANUAL_ASSET_TYPES.map((value) => ({ value, label: assetTypeLabel(value, L) }))}
                />
              </Form.Item>
              <Form.Item label={L("generated.value")}>
                <Input value={assetForm.value} onChange={(event) => setAssetForm({ ...assetForm, value: event.target.value })} />
              </Form.Item>
              <Form.Item className="span-field" label={L("generated.riskFlag")}>
                <Select
                  value={assetForm.riskFlag}
                  onChange={(value) => setAssetForm({ ...assetForm, riskFlag: value })}
                  allowClear
                  placeholder={L("generated.riskFlagHint")}
                  options={MANUAL_RISK_FLAGS.map((value) => ({ value, label: riskFlagLabel(value, L) }))}
                />
              </Form.Item>
            </div>
            <Button type="primary" onClick={() => runAction(ingestCandidateAsset, L("generated.ingestAssetFailed"))}>{L("generated.addCandidate")}</Button>
          </Form>
        </AdvancedSection>
      </Panel>
      {/* The deep view of the same subject as the asset graph: relations as the Neo4j
          mirror holds them, expanded by hops.  It answers what the graph above cannot --
          what else is *indirectly* related -- and produces no findings of its own. */}
      <AdvancedSection
        className="asset-collapsible-panel span-12"
        title={L("generated.graphExplorer")}
        meta={graphExpand ? L("generated.graphMeta", { nodes: graphExpand.nodes.length, edges: graphExpand.edges.length }) : L("generated.graphMetaIdle")}
        description={L("generated.graphExplorerHint")}
      >
        <Space wrap style={{ marginBottom: 12 }}>
          <span className="muted">{L("generated.graphExpandHint")}</span>
          <span className="muted">{L("generated.graphMaxHops")}:</span>
          <Select
            style={{ width: 100 }}
            value={graphHops}
            onChange={(value) => setGraphHops(value)}
            options={[1, 2, 3].map((hops) => ({ value: hops, label: String(hops) }))}
          />
          <Button type="primary" loading={graphExpanding} onClick={() => runAction(runGraphExpand, L("generated.graphExpandFailed"))}>
            {L("generated.graphExpandAction")}
          </Button>
        </Space>
        {graphExpandError ? (
          <Alert
            type="warning"
            showIcon
            message={graphExpandError.includes("not enabled") ? L("generated.graphNeo4jDisabled") : L("generated.graphExpandError")}
            description={graphExpandError}
          />
        ) : null}
        {graphExpand ? (
          <div className="graph-explorer-result">
            <Space wrap style={{ marginBottom: 10 }}>
              <Badge tone="neutral">{L("generated.graphExpansionNodes", { value1: graphExpand.nodes.length })}</Badge>
              <Badge tone="neutral">{L("generated.graphExpansionEdges", { value1: graphExpand.edges.length })}</Badge>
            </Space>
            <div className="graph-node-groups">
              {Object.entries(groupGraphNodes(graphExpand.nodes, L)).map(([label, items]) => (
                <div className="graph-node-group" key={label}>
                  <strong>
                    {graphNodeLabel(label, L)} ({items.length})
                  </strong>
                  <div className="cluster-grid">
                    {items.slice(0, 12).map((item, index) => (
                      <span className="cluster-chip" key={index}>
                        {graphNodeValue(item) ||
                          graphLabelById.get(graphNodeIdentity(item)) ||
                          L("generated.graphNodeUnnamed")}
                      </span>
                    ))}
                    {items.length > 12 ? <span className="muted">+{items.length - 12}</span> : null}
                  </div>
                </div>
              ))}
            </div>
            {graphExpand.edges.length ? (
              <div className="graph-edge-list">
                <strong>{L("generated.graphEdges")}</strong>
                <ul className="path-list">
                  {graphExpand.edges.slice(0, 30).map((edge, index) => (
                    <li key={index}>
                      <span className="analysis-tag">{graphRelationLabel(edge.type, L)}</span>
                      <span className="muted">
                        {(() => {
                          const start = graphEdgeEndpointValue(edge.start, edge.start_value, graphExpand.nodes, L);
                          const end = graphEdgeEndpointValue(edge.end, edge.end_value, graphExpand.nodes, L);
                          // An asset and the service that lives on it can carry the same readable
                          // value (both are `http://host:port/`), and the row then read
                          // "A → A" -- as if the graph held a loop.  Two nodes that render the
                          // same say which kind they are; the mirror already carries the labels.
                          if (start !== end) return `${start} → ${end}`;
                          return `${start}（${graphNodeLabel(edge.start_label, L)}） → ${end}（${graphNodeLabel(edge.end_label, L)}）`;
                        })()}
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </div>
        ) : graphExpandError ? null : (
          <Empty>{L("generated.graphExpandNotRun")}</Empty>
        )}
      </AdvancedSection>

      {/* Inventory is the operator's working list: it stays visible next to the
          graph/recommendation flow instead of hiding behind a collapse. */}
      <Panel title={L("generated.assets.476cac07")} eyebrow={L("generated.inventoryEyebrow")} span="span-12">
        <div className="asset-inventory-controls" role="search">
          <Input
            allowClear
            prefix={<SearchOutlined />}
            value={assetQuery}
            onChange={(event) => setAssetQuery(event.target.value)}
            placeholder={L("generated.searchAssets")}
            aria-label={L("generated.searchAssets")}
          />
          <span className="muted">{L("generated.attention")}:</span>
          <Select
            value={attentionFilter}
            onChange={(value) => {
              setAttentionFilter(value);
              setAssetPage(1);
            }}
            options={[
              { value: "all", label: L("generated.filterAll") },
              { value: "high", label: L("generated.riskHigh") },
              { value: "mid", label: L("generated.riskMedium") },
              { value: "low", label: L("generated.riskLow") },
            ]}
          />
          <span className="muted">{L("generated.status")}:</span>
          <Select
            value={statusFilter}
            onChange={(value) => {
              setStatusFilter(value);
              setAssetPage(1);
            }}
            options={[
              { value: "all", label: L("generated.filterAll") },
              { value: "candidate", label: assetStatusLabel("candidate", L) },
              { value: "approved", label: assetStatusLabel("approved", L) },
              { value: "rejected", label: assetStatusLabel("rejected", L) },
            ]}
          />
          {/* Type filter + page size: at scale the table is grouped/paged rather
              than rendered as one long list. */}
          <span className="muted">{L("generated.type.169e5ba6")}:</span>
          <Select
            value={assetTypeFilter}
            onChange={(value) => {
              setAssetTypeFilter(value);
              setAssetPage(1);
            }}
            aria-label={L("generated.sortByType")}
            options={[
              { value: "all", label: L("generated.filterAll") },
              ...Object.keys(typeCounts)
                .sort()
                .map((type) => ({ value: type, label: `${assetTypeLabel(type, L)} · ${typeCounts[type]}` })),
            ]}
          />
          <span className="muted">{L("generated.perPage")}:</span>
          <Select
            value={assetPageSize}
            onChange={(value) => setAssetPageSize(value)}
            aria-label={L("generated.perPage")}
            options={[25, 50, 100].map((size) => ({ value: size, label: String(size) }))}
          />
          <Select
            value={assetSortKey}
            onChange={(value) => {
              setAssetSortKey(value);
              setAssetPage(1);
            }}
            options={[
              { value: "attention", label: L("generated.sortByAttention") },
              { value: "value", label: L("generated.sortByAsset") },
              { value: "type", label: L("generated.sortByType") },
              { value: "status", label: L("generated.sortByStatus") },
              { value: "coverage", label: L("generated.sortByCoverage") },
              { value: "ownership", label: L("generated.sortByOwnership") },
              { value: "sources", label: L("generated.sortBySources") },
            ]}
            aria-label={L("generated.assetSortBy")}
          />
          <Button
            type="text"
            className="asset-sort-button"
            onClick={() => setAssetSortDirection((current) => current === "asc" ? "desc" : "asc")}
            icon={assetSortDirection === "asc" ? <ArrowUpOutlined /> : <ArrowDownOutlined />}
            title={assetSortDirection === "asc" ? L("generated.sortAscending") : L("generated.sortDescending")}
            aria-label={assetSortDirection === "asc" ? L("generated.sortAscending") : L("generated.sortDescending")}
          >
            {assetSortDirection === "asc" ? L("generated.ascending") : L("generated.descending")}
          </Button>
          <span className="muted">
            {L("generated.filteredCount", { value1: filteredAssets.length })} / {assets.length}
          </span>
        </div>
        <div
          className="asset-batch-actions"
          style={{
            display: "flex",
            alignItems: "center",
            flexWrap: "wrap",
            gap: 8,
            marginBottom: 12,
            padding: "8px 12px",
            border: "1px solid rgba(255,255,255,0.08)",
            borderRadius: 8,
            background: "rgba(255,255,255,0.03)",
          }}
        >
          <Badge tone={selectedAssetIds.length ? "info" : "neutral"}>
            {L("generated.selectedAssetsCount", { value1: selectedAssetIds.length })}
          </Badge>
          {selectedAssetIds.length ? (
            <>
              <Button
                size="small"
                type="primary"
                disabled={selectedAllApproved}
                onClick={() =>
                  runAction(async () => {
                    const approved = await approveSelectedAssets();
                    if (approved) {
                      selectAssets([]);
                      onRefresh();
                    }
                  }, L("generated.approveAssetsFailed"))
                }
              >
                {L("generated.approveTargets")}
              </Button>
              <Button
                size="small"
                danger
                onClick={() =>
                  runAction(async () => {
                    await rejectSelectedAssets();
                    selectAssets([]);
                    onRefresh();
                  }, L("generated.rejectAssetsFailed"))
                }
              >
                {L("generated.rejectSelected")}
              </Button>
              <Button
                size="small"
                disabled={!selectedAllApproved}
                onClick={() => runAction(runWebSurfaceProbe, L("generated.webSurfaceProbeFailed"))}
              >
                {L("generated.probeWebSurface")}
              </Button>
              <Button
                size="small"
                disabled={!handoffTargetsWithoutRun.length}
                onClick={() =>
                  runAction(() => prepareHostRuns(handoffTargetsWithoutRun), L("generated.createHostPentestFailed"))
                }
              >
                {L("generated.previewHostHandoff")}
              </Button>
              <Button size="small" onClick={() => selectAssets([])}>
                {L("generated.clearSelection")}
              </Button>
            </>
          ) : (
            <span className="muted">{L("ui.batchOpsHint")}</span>
          )}
        </div>
        <div className="table-shell product-table-shell">
          <table>
            <thead>
              <tr>
                <th>
                  <Space size={4}>
                    <Checkbox
                      checked={allFilteredSelected}
                      indeterminate={!allFilteredSelected && someFilteredSelected}
                      title={L("generated.selectAllFiltered")}
                      onChange={(event) =>
                        selectAssets(
                          event.target.checked
                            ? filteredAssetIds
                            : selectedAssetIds.filter((assetId) => !filteredAssetIds.includes(assetId)),
                        )
                      }
                    />
                    <span>{L("generated.select")}</span>
                  </Space>
                </th>
                <th>
                  <SortableAssetHeader
                    label={L("generated.asset")}
                    sortKey="value"
                    activeSortKey={assetSortKey}
                    direction={assetSortDirection}
                    onChange={handleAssetSort}
                  />
                </th>
                <th>
                  <SortableAssetHeader
                    label={L("generated.type.169e5ba6")}
                    sortKey="type"
                    activeSortKey={assetSortKey}
                    direction={assetSortDirection}
                    onChange={handleAssetSort}
                  />
                </th>
                <th>
                  <SortableAssetHeader
                    label={L("generated.status")}
                    sortKey="status"
                    activeSortKey={assetSortKey}
                    direction={assetSortDirection}
                    onChange={handleAssetSort}
                  />
                </th>
                <th>
                  <SortableAssetHeader
                    label={L("generated.attention")}
                    sortKey="attention"
                    activeSortKey={assetSortKey}
                    direction={assetSortDirection}
                    onChange={handleAssetSort}
                    hint={L("generated.attentionColumnHint")}
                  />
                </th>
                <th>
                  <SortableAssetHeader
                    label={L("generated.webCoverage")}
                    sortKey="coverage"
                    activeSortKey={assetSortKey}
                    direction={assetSortDirection}
                    onChange={handleAssetSort}
                  />
                </th>
                <th>
                  <SortableAssetHeader
                    label={L("generated.sources")}
                    sortKey="sources"
                    activeSortKey={assetSortKey}
                    direction={assetSortDirection}
                    onChange={handleAssetSort}
                  />
                </th>
                <th>
                  <SortableAssetHeader
                    label={L("generated.ownership.4a6ed0c0")}
                    sortKey="ownership"
                    activeSortKey={assetSortKey}
                    direction={assetSortDirection}
                    onChange={handleAssetSort}
                  />
                </th>
                <th>{L("generated.risk")}</th>
                <th>{L("generated.actions")}</th>
              </tr>
            </thead>
            <tbody>
              {visibleAssets.map((asset) => {
                const expanded = expandedAssetIds.includes(asset.asset_id);
                const attentionScore = attentionRankOf(asset);
                const attention = attentionLevelOf(asset);
                const displayStatus = effectiveAssetStatus(asset);
                return (
                  <Fragment key={asset.asset_id}>
                    <tr>
                      <td>
                        <Space size={4}>
                          <Button
                            size="small"
                            type="text"
                            title={L("generated.viewMappingDetails")}
                            onClick={() => toggleExpanded(asset.asset_id)}
                          >
                            {expanded ? "▾" : "▸"}
                          </Button>
                          <Checkbox
                            aria-label={L("generated.select.8f3afc01", { value1: asset.value })}
                            checked={selectedAssetIds.includes(asset.asset_id)}
                            onChange={() => toggleAsset(asset.asset_id)}
                          />
                        </Space>
                      </td>
                      <td>
                        <strong>{compact(asset.value, 72)}</strong>
                      </td>
                      <td>{assetTypeLabel(asset.asset_type, L)}</td>
                      <td>
                        <Badge tone={assetStatusTone(displayStatus)}>{assetStatusLabel(displayStatus, L)}</Badge>
                        {asset.approval_basis === "platform_auto" ? (
                          <Tooltip title={L("generated.approvalBasisPlatformAutoHint")}>
                            <span style={{ marginLeft: 6, display: "inline-flex" }}>
                              <Badge tone="neutral">{L("generated.approvalBasisPlatformAuto")}</Badge>
                            </span>
                          </Tooltip>
                        ) : null}
                        {asset.approval_basis === "operator" ? (
                          <span style={{ marginLeft: 6, display: "inline-flex" }}>
                            <Badge tone="neutral">{L("generated.approvalBasisOperator")}</Badge>
                          </span>
                        ) : null}
                      </td>
                      <td>
                        {(() => {
                          const decided = modelPriorityByAsset.get(asset.asset_id);
                          const level = decided ? decided.attention_level : attention;
                          return (
                            <Tooltip
                              title={
                                decided
                                  ? L("generated.attentionFromModel", { value1: decided.reason || "" })
                                  : L("generated.attentionFromRules", { value1: attentionScore })
                              }
                            >
                              <Badge tone={attentionTone(level === "high" ? 4 : level === "mid" ? 2 : 0)}>
                                {level === "high" ? L("generated.riskHigh") : level === "mid" ? L("generated.riskMedium") : L("generated.riskLow")}
                                {decided ? null : <span className="muted"> · {L("generated.ruleTag")}</span>}
                              </Badge>
                            </Tooltip>
                          );
                        })()}
                      </td>
                      <td>
                        <Badge tone={coverageTone(asset.web_coverage)}>
                          {webCoverageLabel(asset.web_coverage || "uncovered", L)}
                        </Badge>
                      </td>
                      <td>
                        <span>{assetSourceSummary(asset, L)}</span>
                        {assetSourceNotes(asset, L) ? (
                          // The reason is the answer to "why is this asset here", so it is a line
                          // the operator can read rather than a tooltip they have to find.
                          <small className="muted asset-source-note">{assetSourceNotes(asset, L)}</small>
                        ) : null}
                      </td>
                      <td>
                        <Badge tone={ownershipTone(asset.ownership_confidence)}>
                          {ownershipLabel(asset.ownership_confidence, L)}
                        </Badge>
                      </td>
                      <td>{asset.risk_flags?.slice(0, 3).map((flag) => riskFlagLabel(flag, L)).join(" / ") || "-"}</td>
                      <td>
                        <Space wrap size={4}>
                          {displayStatus === "candidate" ? (
                            <>
                              <Button size="small" type="primary" onClick={() => runAction(() => approveAsset(asset.asset_id), L("generated.approveAssetsFailed"))}>
                                {L("generated.approve.b96f0dc7")}
                              </Button>
                              <Button size="small" danger onClick={() => runAction(() => rejectAsset(asset.asset_id), L("generated.rejectAssetsFailed"))}>
                                {L("generated.reject")}
                              </Button>
                            </>
                          ) : null}
                          {displayStatus === "approved" ? (
                            <Button size="small" onClick={() => runAction(() => probeAsset(asset.asset_id), L("generated.webSurfaceProbeFailed"))}>
                              {L("generated.probeWebSurface")}
                            </Button>
                          ) : null}
                        </Space>
                      </td>
                    </tr>
                    {expanded ? (
                      <tr className="asset-mapping-detail-row">
                        <td colSpan={10}>
                        <AssetMappingDetails
                            asset={asset}
                            assetGraph={assetGraph}
                            webAssessment={webAssessment}
                            riskScore={attentionRankOf(asset)}
                            liveCount={liveCountByAsset.get(asset.asset_id) || 0}
                            L={L}
                          />
                        </td>
                      </tr>
                    ) : null}
                  </Fragment>
                );
              })}
              {!assets.length ? (
                <tr>
                  <td colSpan={10}>{L("generated.noAssetsYetStartFromTheCockpitOrRunPassiveDiscovery")}</td>
                </tr>
              ) : null}
              {assets.length && !filteredAssets.length ? (
                <tr>
                  <td colSpan={10}>{L("generated.noAssetsMatchFilter")}</td>
                </tr>
              ) : null}
            </tbody>
          </table>
          {filteredAssets.length > 1 ? (
            <Pagination
              className="asset-inventory-pagination"
              current={safeAssetPage}
              pageSize={ASSET_PAGE_SIZE}
              total={filteredAssets.length}
              onChange={setAssetPage}
              showSizeChanger={false}
              hideOnSinglePage={false}
              showTotal={(total, range) => `${range[0]}-${range[1]} / ${total}`}
            />
          ) : null}
        </div>
      </Panel>




      <Panel title={L("generated.stage1Recommendations")} eyebrow={L("generated.stage2GuidanceEyebrow")} span="span-12">
        {recommendations.length ? (
          <div className="recommendation-list">
            {recommendations.map((recommendation) => (
              <span className="recommendation-chip" key={recommendation.asset_id}>
                <strong>{compact(recommendation.value, 44)}</strong>
                {/* The level and the score used to sit next to each other as "低关注 · 1", with a
                    second "存活 × 2" that read like another score; the chip now says what each
                    number counts. */}
                <Tooltip title={L("generated.attentionScoreHint", { value1: recommendation.attention_score })}>
                  <Badge tone={attentionTone(recommendation.attention_score)}>
                    {L("generated.attention")}：
                    {recommendation.attention_score >= 4
                      ? L("generated.riskHigh")
                      : recommendation.attention_score >= 2
                        ? L("generated.riskMedium")
                        : L("generated.riskLow")}
                  </Badge>
                </Tooltip>
                {recommendation.live_service_count ? (
                  <Badge tone="ok">
                    {L("generated.liveServicesCount", { value1: recommendation.live_service_count })}
                  </Badge>
                ) : null}
                {recommendation.reasons.length ? (
                  <span className="recommendation-reasons">
                    {recommendation.source === "model" && recommendation.reason
                      ? L("generated.attentionFromModel", { value1: recommendation.reason })
                      : `${L("generated.recommendationReasonPrefix")}${recommendation.reasons
                          .slice(0, 4)
                          .map((reason) => recommendationReasonLabel(reason, L))
                          .join(" · ")}`}
                  </span>
                ) : null}
                <Badge tone={recommendation.source === "model" ? "ok" : "neutral"}>
                  {recommendation.source === "model" ? L("generated.sourceModel") : L("generated.sourceRules")}
                </Badge>
              </span>
            ))}
            <Button
              type="primary"
              onClick={() => selectAssets(recommendations.map((recommendation) => recommendation.asset_id))}
            >
              {L("generated.selectRecommendedTargets", { value1: recommendations.length })}
            </Button>
          </div>
        ) : (
          <Empty>{L("generated.noStage1RecommendationsYet")}</Empty>
        )}
      </Panel>



      <AdvancedSection
        className="asset-collapsible-panel span-12"
        defaultOpen
        title={L("generated.assetAnalysisTitle")}
        meta={L("generated.assetAnalysisMeta", {
          assets: assets.length,
          high: riskBuckets.high,
          unknown: unknownOwnershipCount,
        })}
        description={L("generated.assetAnalysisEyebrow")}
      >
        <div className="asset-analysis-body">
        <div className="metric-grid">
          <span>{L("generated.assets")}: {assets.length}</span>
          <span>{L("generated.asset.d5b7f565")} {L("ui.rootDomains", { count: typeCounts.root_domain || 0 })}</span>
          <span>{L("generated.subdomain")}: {typeCounts.subdomain || 0}</span>
          <span>IP: {typeCounts.ip || 0}</span>
          <span>{L("generated.webService")}: {(typeCounts.service || 0) + observations.length}</span>
          <span>{L("generated.liveWebTargets")}: {liveWebTargetCount}</span>
          <span>{L("generated.riskHigh")}: {riskBuckets.high}</span>
        </div>
        <div className="asset-analysis-grid">
          <div className="soft-result-card">
            <strong>{L("generated.riskDistribution")}</strong>
            {(["high", "mid", "low"] as const).map((bucket) => (
              <div className="risk-bar-row" key={bucket}>
                <span>{bucket === "high" ? L("generated.riskHigh") : bucket === "mid" ? L("generated.riskMedium") : L("generated.riskLow")}</span>
                <div className="risk-bar">
                  <div
                    className={`risk-bar-fill ${bucket}`}
                    style={{ width: `${Math.round((riskBuckets[bucket] / riskTotal) * 100)}%` }}
                  />
                </div>
                <span>{riskBuckets[bucket]}</span>
              </div>
            ))}
            {Object.entries(riskFlagCounts)
              .sort((a, b) => b[1] - a[1])
              .slice(0, 6)
              .map(([flag, count]) => (
                <span className="analysis-tag" key={flag}>{riskFlagLabel(flag, L)} × {count}</span>
              ))}
          </div>
          <div className="soft-result-card">
            <strong>{L("generated.ownershipMix")}</strong>
            <span>{L("generated.firstParty")}: {firstPartyCount}</span>
            <span>{L("generated.thirdParty")}: {thirdPartyCount}</span>
            <span>{L("generated.ownershipNotAssessed")}: {unknownOwnershipCount}</span>
          </div>
          <div className="soft-result-card">
            <strong>{L("generated.topAttentionAssets")}</strong>
            {topAttention.length ? (
              <ul className="analysis-asset-list">
                {topAttention.map(({ asset, score, live }) => (
                  <li key={asset.asset_id}>
                    <span className="analysis-asset-value">{compact(asset.value, 40)}</span>
                    <Badge tone={attentionTone(score)}>
                      {score >= 4 ? L("generated.riskHigh") : score >= 2 ? L("generated.riskMedium") : L("generated.riskLow")}
                    </Badge>
                    {live ? <Badge tone="ok">{L("generated.alive")} × {live}</Badge> : null}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="empty">{L("generated.noAttentionAssets")}</p>
            )}
          </div>
        </div>
        </div>
      </AdvancedSection>


      <AdvancedSection
        className="asset-collapsible-panel span-12"
        defaultOpen
        title={L("generated.stage1Correlations")}
        meta={L("generated.correlationMeta", {
          clusters: correlations?.clusters.length || 0,
          paths: (correlations?.candidate_paths.length || 0) + (correlations?.attack_paths.length || 0),
        })}
        description={L("generated.asmCorrelationEyebrow")}
      >
        {/* What this block answers, in the panel rather than behind the ⓘ: the operator
            asked for each mapping block to say which question it answers. */}
        <p className="muted">{L("assets.hint.correlations")}</p>
        {correlations &&
        (correlations.clusters.length || correlations.candidate_paths.length || correlations.attack_paths.length) ? (
          <>
            <div className="correlation-layout">
              <div className="correlation-section">
                <div className="correlation-section-head">
                  <strong>{L("generated.correlationClusters")}</strong>
                  <span className="muted">
                    {L("generated.listRange", {
                      shown: pagedClusters.length,
                      total: filteredClusters.length,
                    })}
                  </span>
                </div>
                {correlations.clusters.length ? (
                  <>
                    {clusterTypes.length > 1 ? (
                      <Select
                        size="small"
                        value={clusterTypeFilter}
                        onChange={setClusterTypeFilter}
                        aria-label={L("generated.correlationClusters")}
                        options={[
                          { value: "all", label: L("generated.filterAll") },
                          ...clusterTypes.map((type) => ({
                            value: type,
                            label: `${clusterTypeLabel(type, L)} · ${
                              (correlations.clusters || []).filter((item) => item.cluster_type === type).length
                            }`,
                          })),
                        ]}
                      />
                    ) : null}
                    <div className="cluster-grid">
                      {pagedClusters.map((cluster, index) => (
                        <span className="cluster-chip" key={`${cluster.cluster_type}-${cluster.key}-${index}`}>
                          <strong>
                            {clusterTypeLabel(cluster.cluster_type, L)}: {cluster.key}
                          </strong>
                          <span>{L("generated.clusterMemberCount", { value1: cluster.member_count })}</span>
                          {cluster.note ? <span className="muted">{cluster.note}</span> : null}
                        </span>
                      ))}
                    </div>
                    <ListPager
                      total={filteredClusters.length}
                      pageSize={CORRELATION_PAGE_SIZE}
                      page={clusterPage}
                      onChange={setClusterPage}
                    />
                  </>
                ) : (
                  <p className="muted">{L("generated.noCorrelationClustersYet")}</p>
                )}
              </div>
              <div className="correlation-section">
                <div className="correlation-section-head">
                  <strong>{L("generated.candidateAttackPaths")}</strong>
                  <span className="muted">
                    {L("generated.listRange", {
                      shown: pagedCandidatePaths.length,
                      total: filteredCandidatePaths.length,
                    })}
                  </span>
                </div>
                {correlations.candidate_paths.length ? (
                  <>
                    <Space wrap size={6}>
                      <Input.Search
                        allowClear
                        size="small"
                        style={{ width: 180 }}
                        placeholder={L("generated.searchCandidatePaths")}
                        onChange={(event) => setCandidatePathQuery(event.target.value)}
                      />
                      <Select
                        size="small"
                        value={candidatePathFilter}
                        onChange={setCandidatePathFilter}
                        aria-label={L("generated.attention")}
                        options={[
                          { value: "all", label: L("generated.filterAll") },
                          { value: "high", label: L("generated.riskHigh") },
                          { value: "mid", label: L("generated.riskMedium") },
                          { value: "low", label: L("generated.riskLow") },
                        ]}
                      />
                    </Space>
                    <ul className="path-list">
                      {pagedCandidatePaths.map((path) => (
                        <li key={path.path_id}>
                          <strong>{compact(path.asset_value, 36)}</strong>
                          <Tooltip title={path.channel_type}>
                            <Badge tone={attentionTone(path.attention_score)}>
                              {attackChannelLabel(path.channel_type, L)}
                            </Badge>
                          </Tooltip>
                          {path.validation_tool ? (
                            <Tooltip title={path.validation_tool}>
                              <Badge tone="neutral">{validationToolLabel(path.validation_tool, L)}</Badge>
                            </Tooltip>
                          ) : null}
                          {path.gate ? (
                            <Tooltip title={path.gate}>
                              <Badge tone="neutral">{pathGateLabel(path.gate, L)}</Badge>
                            </Tooltip>
                          ) : null}
                          {/* How to validate is a strategy decision, so the reader must be able to
                              tell the model's plan from the platform's fixed mapping (C.46). */}
                          <Tooltip
                            title={
                              path.source === "model"
                                ? L("generated.validationRationaleHint", { value1: path.validation_rationale || "" })
                                : L("generated.validationFromRulesHint")
                            }
                          >
                            <Badge tone={path.source === "model" ? "ok" : "neutral"}>
                              {path.source === "model" ? L("generated.sourceModel") : L("generated.sourceRules")}
                            </Badge>
                          </Tooltip>
                          <span className="muted">{compact(path.url, 72)}</span>
                        </li>
                      ))}
                    </ul>
                    <ListPager
                      total={filteredCandidatePaths.length}
                      pageSize={CORRELATION_PAGE_SIZE}
                      page={candidatePathPage}
                      onChange={setCandidatePathPage}
                    />
                  </>
                ) : (
                  <p className="muted">{L("generated.noCandidateAttackPathsYet")}</p>
                )}
              </div>
            </div>
            {correlations.attack_paths.length ? (
              <div className="attack-path-analysis">
                <div className="correlation-section-head">
                  <strong>{L("generated.llmAttackPaths")}</strong>
                  <span className="muted">
                    {L("generated.listRange", {
                      shown: pagedAttackPaths.length,
                      total: filteredAttackPaths.length,
                    })}
                  </span>
                </div>
                {attackPathPriorities.length > 1 ? (
                  <Select
                    size="small"
                    value={attackPathPriorityFilter}
                    onChange={setAttackPathPriorityFilter}
                    aria-label={L("generated.llmAttackPaths")}
                    options={[
                      { value: "all", label: L("generated.filterAll") },
                      ...attackPathPriorities.map((priority) => ({
                        value: priority,
                        label: riskFlagLabel(priority, L),
                      })),
                    ]}
                  />
                ) : null}
                {pagedAttackPaths.map((path) => (
                  <div className="attack-path-card" key={path.path_id}>
                    <div className="attack-path-head">
                      <strong>{path.title}</strong>
                      <Badge tone={priorityTone(path.priority)}>
                        {riskFlagLabel(path.priority, L)}
                      </Badge>
                      <span className="muted">
                        {L("generated.confidence")}: {Math.round(path.confidence * 100)}%
                      </span>
                    </div>
                    {path.rationale ? <p>{path.rationale}</p> : null}
                    {path.chain.length ? (
                      <div className="path-chain">
                        {path.chain.map((step, index) => (
                          <span key={index}>{step}</span>
                        ))}
                      </div>
                    ) : null}
                    {path.validation_sequence.length ? (
                      <div className="path-validation">
                        {path.validation_sequence.map((step, index) => (
                          <span className="analysis-tag" key={index}>{step}</span>
                        ))}
                      </div>
                    ) : null}
                  </div>
                ))}
                <ListPager
                  total={filteredAttackPaths.length}
                  pageSize={ATTACK_PATH_PAGE_SIZE}
                  page={attackPathPage}
                  onChange={setAttackPathPage}
                />
              </div>
            ) : null}
          </>
        ) : (
                  <Empty>
                    {L("generated.noCorrelationDataYetDetail", { value1: String(approvedCount) })}
                  </Empty>
        )}
      </AdvancedSection>

      {/* Stage 1's deliverable, read from the same projection the disposal view uses
          (C45): what the mapping phase produced.  It sits *after* the asset inventory
          because it summarises that inventory -- at the top of the page it answered a
          question the reader had not been shown the material for yet. */}
      {engagementId ? <ReconBoard engagementId={engagementId} /> : null}

      {/* Mapping depth sits directly under the graph + actions so "what did we
          map, how deep, and what is still open" is answered where the operator
          is already looking; its own sections stay collapsed. */}
      <AsmDepthPanel L={L} view={asmDepth} loading={asmDepthLoading} error={asmDepthError} />

      <AdvancedSection
        className="asset-collapsible-panel span-12"
        defaultOpen
        title={L("generated.webAssessmentResults")}
        meta={L("generated.webAssessmentMeta", { findings: findingCount, services: observations.length })}
        description={L("generated.surfaceEyebrow")}
      >
        <p className="muted">{L("assets.hint.webAssessment")}</p>
        {webAssessment?.assessment_present || lastWebProbe ? (
          <Stage1ResultDetails
            status={flowState?.ready_for_handoff ? "handoff_ready" : "running"}
            coverage={stage1Coverage}
            assetLabel={(assetId) => {
              const match = assets.find((asset) => asset.asset_id === assetId);
              return match?.value || maskInternalId(assetId);
            }}
            webSurface={webAssessment?.web_surface ? { ...webAssessment.web_surface } : {}}
            candidateFindings={(webAssessment?.candidate_findings || []).map((finding) => ({ ...finding }))}
            toolFailures={(lastWebProbe?.run.command_failures || []).map((failure) => ({
              tool_id: failure.tool_name,
              summary: failure.failure_reason,
              error_type: failure.failure_category,
              repair_hint: failure.repair_hint,
            }))}
            workerFailures={workerFailures}
            blockers={lastWebProbe?.run.repair_plan?.actions?.map((action) => action.operator_action).filter(Boolean) || []}
            L={L}
            onOpenReports={onOpenReports}
            onDeepTestFinding={handleDeepTestFinding}
          />
        ) : <Empty>{L("generated.noWebAssessmentCandidatesYet")}</Empty>}
        {findingCount ? (
          <div className="web-assessment-summary">
            <div className="web-assessment-summary-actions">
              <Button onClick={onOpenReports}>{L("conversation.stage1.openReports")}</Button>
            </div>
          </div>
        ) : null}
      </AdvancedSection>

      {/* Technology inventory is where version → known-vulnerability lands: the
          CVE chips render on the component row itself instead of in a
          disconnected card, and it keeps its own search/sort/pagination. */}
      <Panel
        title={L("generated.technologyInventory")}
        eyebrow={L("generated.exposureEyebrow")}
        span="span-12"
        className="asset-technology-panel"
      >
        <p className="muted">{L("assets.hint.technology")}</p>
        <div className="surface-signal-strip">
          <div className="surface-signal">
            <span>{L("generated.webService")}</span>
            <strong>{observations.length}</strong>
          </div>
          <div className="surface-signal">
            <span>{L("generated.observedEndpoints")}</span>
            <strong>
              {(webAssessment?.web_surface?.urls?.length || 0) +
                (webAssessment?.web_surface?.api_endpoints?.length || 0)}
            </strong>
          </div>
          <div className="surface-signal">
            <span>{L("generated.wafCdn")}</span>
            <strong>{wafCdnSummary}</strong>
          </div>
        </div>
        <TechnologyInventory records={technologyRecords} L={L} cveIndex={cveIndex} />
      </Panel>

      <AdvancedSection
        className="asset-collapsible-panel span-12"
        defaultOpen
        title={L("generated.testIdentities")}
        meta={L("generated.testIdentityMeta", { count: testIdentities.length })}
        description={L("generated.testIdentitiesEyebrow")}
      >
        <Space orientation="vertical" size={12} style={{ width: "100%" }}>
          {testIdentities.length ? (
            <ul style={{ margin: 0, paddingLeft: 16 }}>
              {testIdentities.map((item) => (
                <li key={item.identity_id} style={{ marginBottom: 6 }}>
                  <Space wrap>
                    <strong>{item.label}</strong>
                    <Badge tone={item.kind === "session" ? "warn" : "neutral"}>{testIdentityKindLabel(item.kind, L)}</Badge>
                    <span>{item.target || "-"}</span>
                    <span>{item.username || "-"}</span>
                    {item.has_secret ? <Badge tone="ok">{L("generated.testIdentityHasSecret")}</Badge> : null}
                    <Button size="small" onClick={() => revokeTestIdentity(item.identity_id)}>
                      {L("generated.revoke")}
                    </Button>
                  </Space>
                </li>
              ))}
            </ul>
          ) : (
            <Empty>{L("generated.noTestIdentities")}</Empty>
          )}
          <Space wrap>
            <Input
              placeholder={L("generated.identityLabel")}
              value={identityForm.label}
              onChange={(event) => setIdentityForm({ ...identityForm, label: event.target.value })}
              style={{ width: 140 }}
            />
            <Select
              value={identityForm.kind}
              style={{ width: 110 }}
              onChange={(kind) => setIdentityForm({ ...identityForm, kind })}
              options={[
                { value: "login", label: L("generated.testIdentityKindLogin") },
                { value: "session", label: L("generated.testIdentityKindSession") },
                { value: "api_key", label: L("generated.testIdentityKindApiKey") },
              ]}
            />
            <Input
              placeholder={L("generated.identityTarget")}
              value={identityForm.target}
              onChange={(event) => setIdentityForm({ ...identityForm, target: event.target.value })}
              style={{ width: 180 }}
            />
            <Input
              placeholder={L("generated.identityUsername")}
              value={identityForm.username}
              onChange={(event) => setIdentityForm({ ...identityForm, username: event.target.value })}
              style={{ width: 120 }}
            />
            <Input.Password
              placeholder={L("generated.identitySecret")}
              value={identityForm.secret}
              onChange={(event) => setIdentityForm({ ...identityForm, secret: event.target.value })}
              style={{ width: 160 }}
            />
            <Button
              type="primary"
              disabled={!identityForm.label.trim() || identityBusy}
              onClick={() => runAction(() => addTestIdentity(), L("generated.createTestIdentityFailed"))}
            >
              {L("generated.addTestIdentity")}
            </Button>
          </Space>
          <span className="muted">{L("generated.testIdentityHint")}</span>
        </Space>
      </AdvancedSection>

      <AdvancedSection
        className="asset-collapsible-panel span-12"
        defaultOpen
        title={L("generated.runAnalytics")}
        meta={runAnalytics ? L("generated.analyticsMeta", { tasks: runAnalytics.totals?.task_count || runAnalytics.task_count || 0, tokens: runAnalytics.llm_usage?.total_tokens ?? 0 }) : L("generated.analyticsMetaIdle")}
        description={L("generated.analyticsEyebrow")}
      >
        {runAnalytics ? (
          <Space orientation="vertical" size={8} style={{ width: "100%" }}>
            <span>
              {L("generated.analyticsTotals")}:{" "}
              {L("generated.analyticsSummary", {
                tasks: runAnalytics.totals?.task_count || runAnalytics.task_count || 0,
                tools: runAnalytics.totals?.tool_call_count || 0,
                llmCalls: runAnalytics.llm_usage?.model_call_count || 0,
                tokens: runAnalytics.llm_usage?.total_tokens ?? runAnalytics.totals?.total_tokens ?? 0,
                seconds: Math.round((runAnalytics.totals?.latency_ms || 0) / 1000),
                failed: runAnalytics.totals?.failed || 0,
                blocked: runAnalytics.totals?.blocked || 0,
              })}
            </span>
            {runAnalytics.by_worker_kind?.length ? (
              <div className="table-shell product-table-shell">
                <table style={{ width: "100%" }}>
                  <thead>
                    <tr>
                      <th>{L("generated.analyticsWorker")}</th>
                      <th>{L("generated.analyticsTasks")}</th>
                      <th>{L("generated.analyticsDone")}</th>
                      <th>{L("generated.analyticsFail")}</th>
                      <th>{L("generated.analyticsBlocked")}</th>
                      <th>{L("generated.analyticsTools")}</th>
                      <th>{L("generated.analyticsTokens")}</th>
                      <th>{L("generated.analyticsSeconds")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {runAnalytics.by_worker_kind.slice(0, 8).map((row) => (
                      <tr key={row.worker_kind}>
                        <td title={row.worker_kind}>{workerLabel(row.worker_kind, L)}</td>
                        <td>{row.task_count}</td>
                        <td>{row.completed}</td>
                        <td>{row.failed}</td>
                        <td>{row.blocked}</td>
                        <td>{row.tool_call_count}</td>
                        <td>{row.total_tokens}</td>
                        <td>{(row.latency_ms / 1000).toFixed(1)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <Empty>{L("generated.noAnalyticsYet")}</Empty>
            )}
          </Space>
        ) : (
          <Empty>{L("generated.noAnalyticsYet")}</Empty>
        )}
      </AdvancedSection>

    </>
  );
}

function AssetMappingDetails({
  asset,
  assetGraph,
  webAssessment,
  riskScore,
  liveCount,
  L,
}: {
  asset: Asset;
  assetGraph: AssetGraphResponse | null;
  webAssessment: WebAssessmentResponse | null;
  riskScore: number;
  liveCount: number;
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
}) {
  const nodes = assetGraph?.nodes || [];
  const edges = assetGraph?.edges || [];
  const nodeById = new Map(nodes.map((node) => [node.node_id, node]));
  const related = edges
    .filter((edge) => edge.source_id === asset.asset_id || edge.target_id === asset.asset_id)
    .map((edge) => {
      const source = nodeById.get(edge.source_id);
      const target = nodeById.get(edge.target_id);
      return `${source?.label || edge.source_id} ${graphRelationLabel(edge.relation_type, L)} ${target?.label || edge.target_id}`;
    });
  const observations = (webAssessment?.web_surface?.service_observations || []).filter((observation) => {
    const host = String(observation.host || "").toLowerCase();
    const url = String(observation.url || "").toLowerCase();
    const value = asset.value.toLowerCase();
    return value === host || url.includes(value);
  });
  const waf = webAssessment?.web_surface?.waf;
  const cdn = webAssessment?.web_surface?.cdn;
  const scoreLabel = riskScore >= 4 ? L("generated.riskHigh") : riskScore >= 2 ? L("generated.riskMedium") : L("generated.riskLow");

  return (
    <div className="asset-mapping-detail">
      <div className="asset-mapping-grid">
        <div>
          <strong>{L("generated.relations")}</strong>
          {related.length ? (
            <ul>
              {related.slice(0, 12).map((item, index) => (
                <li key={index}>{item}</li>
              ))}
            </ul>
          ) : (
            <p className="muted">{L("generated.noRelationsYet")}</p>
          )}
        </div>
        <div>
          <strong>
            {L("generated.webService")} · {L("generated.live")} {liveCount}
          </strong>
          {observations.length ? (
              <ul className="service-observation-list">
              {observations.map((observation) => {
                const observationTechnologies = buildTechnologyRecords([observation]);
                return (
                <li key={observation.service_id} className="service-observation">
                  <div className="service-observation-summary">
                    <span className="service-observation-endpoint">
                      {observationEndpoint(observation)}
                      {observation.status_code ? ` [${observation.status_code}]` : ""}
                    </span>
                    {observation.title ? <span className="muted">{observation.title}</span> : null}
                  </div>
                  {observationTechnologies.length ? (
                    <div className="service-observation-technologies">
                      {observationTechnologies.map((record) => (
                        <Tooltip
                          key={`${record.name}:${record.version}`}
                          title={record.rawValues.length ? record.rawValues.join("\n") : null}
                        >
                          <Badge tone="neutral">{technologyDisplayLabel(record, L)}</Badge>
                        </Tooltip>
                      ))}
                    </div>
                  ) : null}
                </li>
                );
              })}
              </ul>
          ) : (
            <p className="muted">{L("generated.noServiceObservationsYet")}</p>
          )}
        </div>
        <div>
          <strong>
            {L("generated.risk")} · {scoreLabel} ({riskScore})
          </strong>
          <p>
            {asset.risk_flags?.length ? asset.risk_flags.map((flag) => riskFlagLabel(flag, L)).join(" / ") : "-"}
            {" · "}
            {ownershipLabel(asset.ownership_confidence, L)}
          </p>
          <p>
            {L("generated.waf")}: {observedLabel(waf, L)} · {L("generated.cdn")}: {observedLabel(cdn, L)}
          </p>
        </div>
      </div>
    </div>
  );
}

function webCoverageLabel(
  status: string,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  const labels: Record<string, string> = {
    live: L("generated.coverageLive"),
    waf_blocked: L("generated.coverageWafBlocked"),
    no_response: L("generated.coverageNoResponse"),
    assessed: L("generated.coverageAssessed"),
    probing: L("generated.coverageProbing"),
    uncovered: L("generated.coverageUncovered"),
  };
  return labels[status] || L("generated.coverageUncovered");
}

function readableInternalLabel(value: string): string {
  return value
    .replace(/[_-]+/g, " ")
    .replace(/\b\w/g, (character) => character.toUpperCase());
}

function attackChannelLabel(
  value: string | null | undefined,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  const normalized = String(value || "").trim().toLowerCase();
  const labels: Record<string, string> = {
    login_form: "generated.authentication",
    admin_interface: "generated.adminAndLoginEntryPoints",
    upload_endpoint: "generated.uploadEndpoint",
    api_endpoint: "generated.apiPath",
    exposure_signal: "generated.exposure",
    technology: "generated.technologyMatch",
    waf: "generated.waf",
    cdn: "generated.cdn",
    // The channels the correlation section actually produces.  They used to fall through to the
    // spaced-out token, so a Chinese panel read "Path" / "Query Param".
    path: "generated.channelPath",
    query_param: "generated.channelQueryParam",
    redirect_param: "generated.channelRedirectParam",
  };
  return labels[normalized] ? L(labels[normalized]) : readableInternalLabel(normalized || "-");
}

function validationToolLabel(
  value: string | null | undefined,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  return toolLabel(value, L) || readableInternalLabel("-");
}

function pathGateLabel(
  value: string | null | undefined,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  const normalized = String(value || "").trim().toLowerCase();
  const labels: Record<string, string> = {
    manual_review: "generated.manualReview",
    human_gate: "generated.humanGate",
    operator_gate: "generated.operatorGate",
    safe_validation: "generated.safeValidation",
    open_mode: "riskMode.open_mode",
  };
  return labels[normalized] ? L(labels[normalized]) : readableInternalLabel(normalized || "-");
}

function recommendationReasonLabel(
  reason: string,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  if (reason.startsWith("risk_flag:")) {
    const flag = reason.slice("risk_flag:".length);
    return riskFlagLabel(flag, L);
  }
  const labels: Record<string, string> = {
    live_http: L("generated.reasonLiveHttp"),
    login_surface: L("generated.reasonLoginSurface"),
    api_surface: L("generated.reasonApiSurface"),
    admin_surface: L("generated.reasonAdminSurface"),
    upload_surface: L("generated.reasonUploadSurface"),
  };
  return labels[reason] || reason.replace(/_/g, " ");
}

function clusterTypeLabel(
  clusterType: string,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  const labels: Record<string, string> = {
    shared_ip: L("generated.clusterSharedIp"),
    shared_tech: L("generated.clusterSharedTech"),
    waf_front: L("generated.clusterWafFront"),
    exposure: L("generated.clusterExposure"),
  };
  return labels[clusterType] || clusterType.replace(/_/g, " ");
}

function groupGraphNodes(nodes: GraphExpandNode[], L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): Record<string, GraphExpandNode[]> {
  const groups: Record<string, GraphExpandNode[]> = {};
  for (const node of nodes) {
    const label = node.labels?.[0] || L("generated.other");
    (groups[label] ||= []).push(node);
  }
  return groups;
}

function graphNodeLabel(
  label: string,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  const labels: Record<string, string> = {
    NetsecAsset: L("generated.graphNodeAsset"),
    NetsecService: L("generated.graphNodeService"),
    NetsecFinding: L("generated.graphNodeFinding"),
    NetsecAttackPath: L("generated.graphNodePath"),
    KnowledgeEntity: L("generated.graphNodeKnowledge"),
    KnowledgeChunk: L("generated.graphNodeKnowledgeChunk"),
  };
  return labels[label] || label;
}

function graphNodeValue(node: GraphExpandNode): string {
  const props = node.properties || {};
  /**
   * Readable properties only, and the one that identifies *this* node.
   *
   * An id is an identity, not a name, and printing ids is how the chip row read
   * "websvc_53873b2979d47d7f7e0a".  But the opposite mistake is just as confusing: measured on
   * r25 (2026-09-21) the 服务 group listed `127.0.0.1` three times -- the `host` alone -- for
   * ports 22, 5432 and 8081, and a service that has a URL was labelled with its page title
   * instead.  The edge beside them named the same node `127.0.0.1:5432`, so one node had two
   * names on one screen.  Host and port together are the identity a reader can use.
   */
  const host = String(props.host || "").trim();
  const port = props.port === undefined || props.port === null ? "" : String(props.port).trim();
  const hostPort = host && port ? `${host}:${port}` : host;
  const raw =
    props.name ||
    props.value ||
    props.url ||
    hostPort ||
    props.chunk_key ||
    props.title ||
    "";
  const value = String(raw);
  return value.length > 42 ? `${value.slice(0, 41)}…` : value;
}

/** The identity a mirror node carries, so it can be looked up in the asset graph above. */
function graphNodeIdentity(node: GraphExpandNode): string {
  const props = node.properties || {};
  return String(
    props.service_id ||
      props.asset_id ||
      props.finding_id ||
      props.path_id ||
      props.entity_id ||
      props.chunk_key ||
      "",
  );
}

function graphEdgeEndpointValue(
  endpointId: string,
  endpointValue: string | undefined,
  nodes: GraphExpandNode[],
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  // Prefer the backend-provided readable value unless it is still a raw Neo4j
  // element id (4:<uuid>:<number>), which happens when a node has no readable
  // property.  In that case resolve the id against the expanded node list.
  if (endpointValue && !/^\d+:[0-9a-f-]+:\d+$/i.test(endpointValue)) {
    return endpointValue;
  }
  const match = nodes.find((node) => {
    const props = node.properties || {};
    return (
      props.asset_id === endpointId ||
      props.service_id === endpointId ||
      props.finding_id === endpointId ||
      props.path_id === endpointId ||
      props.entity_id === endpointId ||
      props.chunk_key === endpointId ||
      props.name === endpointId ||
      props.value === endpointId ||
      props.url === endpointId
    );
  });
  const resolved = match ? graphNodeValue(match) : endpointValue || "";
  // Never show a Neo4j element id, and never leave the line empty: a node the mirror holds
  // without a readable property reads as "unnamed node" instead of an internal id.
  if (!resolved || /^\d+:[0-9a-f-]+:\d+$/i.test(resolved)) {
    return L("generated.graphNodeUnnamed");
  }
  return resolved;
}

function stageActionTitle(
  state: {
    assets: Asset[];
    selectedAssetIds: string[];
    selectedApprovedCount: number;
    handoffReadyAssetCount: number;
    hostRuns: HostRunRecord[];
  },
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  if (!state.assets.length) return L("generated.discoverOrAddCandidateAssetsFirst");
  if (!state.selectedAssetIds.length) return L("generated.selectAssetsToWorkOn");
  if (state.selectedApprovedCount < state.selectedAssetIds.length) return L("generated.approveSelectedAssets");
  if (!state.handoffReadyAssetCount) return L("generated.continueWebApiSurfaceProbing");
  if (!state.hostRuns.length) return L("generated.prepareHostAgentHandoff");
  return L("generated.hostStageIsReady");
}

function stageActionHint(
  state: {
    assets: Asset[];
    selectedAssetIds: string[];
    selectedApprovedCount: number;
    handoffReadyAssetCount: number;
    findingCount: number;
    hostRuns: HostRunRecord[];
  },
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  if (!state.assets.length) {
    return L("generated.runPassiveDiscoveryOrManuallyAddACandidateDomainUrlIpCidr");
  }
  if (!state.selectedAssetIds.length) {
    return L("generated.selectOneOrMoreCandidatesFromTheGraphTableThenApproveOr");
  }
  if (state.selectedApprovedCount < state.selectedAssetIds.length) {
    return L("generated.unapprovedAssetsWillNotEnterActiveProbingOrHostTestingApproveOr");
  }
  if (!state.handoffReadyAssetCount) {
    return L("generated.afterApprovalRunNonDestructiveWebProbingToCollectTechStackEntry");
  }
  if (!state.findingCount) {
    return L("generated.webSurfaceIsReadySelectTargetsAndCreateHostPentestRuns");
  }
  if (!state.hostRuns.length) {
    return L("generated.createHostPentestRunsTheSystemValidatesTheHandoffAutomatically");
  }
  return L("generated.hostRunIsCreatedContinueStage2FromTheHostPage");
}

function assetSourceSummary(asset: Asset, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const sources = asset.sources || [];
  if (!sources.length) return "-";
  const named = sources.slice(0, 2).map((source) => sourceTypeLabel(source.source_type || source.source_id, L)).filter(Boolean);
  const suffix = sources.length > named.length ? L("generated.more", { value1: sources.length, value2: sources.length - named.length }) : "";
  return `${named.join(" / ")}${suffix}`;
}

/**
 * Why each source says this asset exists.
 *
 * The planner writes its reason for a target onto the asset's source, so the operator can read
 * where a candidate came from instead of guessing at a source token.  The console says the
 * reasons it knows in the reader's language; anything else is the model's own words.
 */
function assetSourceNotes(asset: Asset, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const notes = (asset.sources || [])
    .map((source) => intakeNoteLabel(source.note || "", L))
    .filter(Boolean);
  return [...new Set(notes)].slice(0, 3).join(" · ");
}

function assetTypeLabel(value: string, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = value.toLowerCase();
  const labels: Record<string, string> = {
    domain: "generated.domain",
    root_domain: "generated.rootDomain.0b88c8e8",
    subdomain: "generated.subdomain.d4e1878d",
    host: "generated.host.3197f2de",
    ip: "generated.ip",
    cidr: "generated.cidr",
    asn: "generated.asn",
    url: "generated.url",
    service: "generated.service.09ce509d",
    certificate: "generated.certificate",
  };
  const label = labels[normalized];
  return label ? L(label) : value.replace(/_/g, " ");
}

function sourceTypeLabel(value: string | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, string> = {
    operator_natural_language: "generated.operatorInput",
    operator_scope: "generated.technologySourceTargetSeed",
    target_seed: "generated.technologySourceTargetSeed",
    // The passive-discovery connector that seeds from the scope the operator gave.  Its
    // internal name reached the page as "scope_seed(1) · 自然语言输入(1)".
    scope_seed: "generated.technologySourceTargetSeed",
    passive: "generated.passive",
    certificate_transparency: "generated.certificateTransparency",
    dns: "generated.dns",
    whois: "generated.whois",
    manual: "generated.manual.f3581aa6",
    // The console itself writes this when the operator adds a candidate by hand; it reached the
    // source column as the raw token "operator_manual".
    operator_manual: "generated.manual.f3581aa6",
    web_probe: "generated.webProbe",
    nuclei: "generated.nucleiSafeTemplate",
  };
  const label = labels[normalized];
  return label ? L(label) : value || "-";
}
function assetStatusLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, string> = {
    candidate: "generated.pendingReview",
    approved: "generated.approved.21391060",
    rejected: "generated.rejected.0065a32a",
    active: "generated.ready.08a93c45",
    stage2_ready: "generated.hostReady",
  };
  const label = labels[normalized];
  return label ? L(label) : String(value || "-").replace(/_/g, " ");
}

function testIdentityKindLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, string> = {
    login: L("generated.testIdentityKindLogin"),
    session: L("generated.testIdentityKindSession"),
    api_key: L("generated.testIdentityKindApiKey"),
  };
  return labels[normalized] || String(value || "-");
}

function ownershipLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, string> = {
    confirmed: "generated.confirmed.9317f733",
    likely_owned: "generated.likelyOwned.b350b985",
    candidate: "generated.candidate.e46ebad9",
    shared: "generated.shared.5de3cf59",
    third_party: "generated.thirdParty.26ff7896",
    // Nothing in the platform records an ownership judgement yet (ledger C.57), so "unknown"
    // means "nobody assessed this", not "assessed and unclear".
    unknown: "generated.ownershipNotAssessed",
  };
  const label = labels[normalized];
  return label ? L(label) : value || "-";
}
// Keep presentation-specific label normalization local to the Assets workspace.
function riskFlagLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, string> = {
    low: "generated.low.207281c3",
    medium: "generated.medium.fc985d4f",
    high: "generated.high.528cba09",
    critical: "generated.critical.8efe89e8",
    exposed_admin: "generated.exposedAdmin",
    exposed_api: "generated.exposedApi",
    waf: "generated.waf",
    cdn: "generated.cdn",
    shared_ip: "generated.sharedIp",
    third_party: "generated.thirdParty.26ff7896",
    // Set by the intake planner when the target URL carries a path; shown raw before this.
    url_path_hint: "generated.urlPathHint",
  };
  const label = labels[normalized];
  return label ? L(label) : value || "-";
}
// Asset-specific presentation helpers end here.

// Keep pipeline phase names localized across the Stage 1 flow states.
function flowPhaseLabel(
  value: string | null | undefined,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  const labels: Record<string, string> = {
    scope_confirmation: "phase.scope_confirmation",
    asset_discovery: "generated.assetDiscovery",
    passive_discovery: "generated.passiveDiscovery",
    asset_review: "generated.assetReview",
    web_surface_assessment: "generated.webSurface",
    web_surface_coverage: "generated.webSurface",
    safe_validation: "generated.safeValidation",
    stage1_summary: "generated.evidenceSummary",
    stage2_handoff: "generated.hostHandoff",
    host_run_start: "generated.hostRunStart",
    host_pentest: "generated.hostPentest",
    host_pentest_running: "generated.hostPentestRunning",
    host_run_review: "generated.hostRunReview",
    evidence_judge: "generated.evidenceJudge.861771d3",
    report: "generated.report.f5cb81dc",
  };
  const label = labels[String(value || "").toLowerCase()];
  return label ? L(label) : String(value || "-");
}
