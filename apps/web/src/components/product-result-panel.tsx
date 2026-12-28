import { Collapse, Descriptions, Space, Tag, Typography } from "antd";

import {
  runtimeV3CapabilityLabel,
  runtimeV3ObservationKindLabel,
  runtimeV3StructuredFieldLabel,
} from "./runtime-v3-format";
import { useI18n } from "../i18n";
import type { NormalizedCapabilityResult } from "../types/product-v3";
import { CapabilityResultPanel } from "./domain-result-panel";
import { ReadableExcerpt } from "./readable-excerpt";

const { Text } = Typography;

export type ProductResultView = {
  result_kind: string;
  summary?: string;
  structured?: Record<string, unknown>;
  truncated?: boolean;
  provenance?: {
    run_ids?: string[];
    evidence_ids?: string[];
    capabilities?: string[];
  };
};

const RESULT_KIND_KEYS: Record<string, string> = {
  dns_records: "r4.result.kind.dnsRecords",
  http_response: "r4.result.kind.httpResponse",
  iam_policy: "r4.result.kind.iamPolicy",
  k8s_manifests: "r4.result.kind.k8sManifests",
  workspace_patch: "r4.result.kind.workspacePatch",
  source_graph: "r4.result.kind.sourceGraph",
};

function boundedValue(value: unknown, L: (key: string) => string): string {
  if (value === null || value === undefined || value === "") return L("r3.common.notAvailable");
  if (typeof value === "boolean") return value ? L("r3.common.yes") : L("r3.common.no");
  if (Array.isArray(value)) {
    if (!value.length) return L("r3.common.notAvailable");
    return value.map((item) => boundedValue(item, L)).join("、").slice(0, 400);
  }
  if (typeof value === "string" || typeof value === "number") return String(value).slice(0, 400);
  try {
    return JSON.stringify(value).slice(0, 400);
  } catch {
    return String(value).slice(0, 400);
  }
}

export function ProductResultPanel({
  view,
  label: explicitLabel,
  result,
  density = "full",
  onOpenDetail,
}: {
  view?: ProductResultView;
  label?: string;
  result?: NormalizedCapabilityResult;
  density?: "compact" | "full";
  onOpenDetail?: () => void;
}) {
  const { L } = useI18n();
  if (result) {
    return (
      <CapabilityResultPanel
        density={density}
        result={result}
        onOpen={onOpenDetail}
      />
    );
  }
  if (!view) {
    return null;
  }
  const labelKey = RESULT_KIND_KEYS[view.result_kind];
  const label = explicitLabel || (labelKey ? L(labelKey) : runtimeV3ObservationKindLabel(L, view.result_kind));
  const entries = Object.entries(view.structured || {}).slice(0, 24);
  return (
    <section className="r4-result-panel">
      <div className="r4-card-top">
        <strong>{label}</strong>
        <Space wrap>
          {view.truncated ? <Tag color="gold">{L("r4.result.truncated")}</Tag> : null}
          {(view.provenance?.capabilities || []).slice(0, 2).map((item) => (
            <Tag key={item} title={item}>{runtimeV3CapabilityLabel(L, item)}</Tag>
          ))}
        </Space>
      </div>
      {view.summary ? <ReadableExcerpt text={view.summary} limit={300} /> : null}
      {entries.length ? (
        <Descriptions
          size="small"
          column={1}
          items={entries.map(([key, value]) => ({
            key,
            label: <span title={key}>{runtimeV3StructuredFieldLabel(L, key)}</span>,
            children: boundedValue(value, L),
          }))}
        />
      ) : <Text type="secondary">{L("r4.result.noStructured")}</Text>}
      {entries.length ? (
        <Collapse
          size="small"
          items={[{
            key: "raw",
            label: L("r4.result.technicalDetails"),
            children: <pre>{JSON.stringify(view.structured, null, 2).slice(0, 12000)}</pre>,
          }]}
        />
      ) : null}
    </section>
  );
}
