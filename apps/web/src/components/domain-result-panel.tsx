import { Collapse, Descriptions, Empty, Space, Tag, Typography } from "antd";
import { Children, type ReactNode } from "react";

import { useI18n } from "../i18n";
import { formatCount } from "../product/number-format";
import { observedText } from "../product/observed-value";
import { formatTimestamp } from "../product/time-format";
import type {
  CapabilityResultAsset,
  CapabilityResultCoverage,
  CapabilityResultDelivery,
  CapabilityResultRelation,
  CapabilityResultSignal,
  NormalizedCapabilityResult,
} from "../types/product-v3";
import {
  DOMAIN_RESULT_GROUP_META,
  domainResultGroupLabel,
  orderedResultFields,
  resultGroupFor,
  type DomainResultGroup,
} from "./domain-result-registry";
import { ReadableExcerpt, normalizeReadableText } from "./readable-excerpt";
import {
  runtimeV3AssetTypeLabel,
  runtimeV3CapabilityLabel,
  runtimeV3CoverageSurfaceLabel,
  runtimeV3EnvironmentKindLabel,
  runtimeV3ObservationKindLabel,
  runtimeV3ObservationStatusLabel,
  runtimeV3ObservationStatusTone,
  runtimeV3StructuredFieldLabel,
} from "./runtime-v3-format";

const { Text } = Typography;

const COVERAGE_TONES: Record<string, string> = {
  observed: "green",
  observed_negative: "cyan",
  unknown: "default",
  blocked: "red",
  unavailable: "orange",
};

const DELIVERY_TONES: Record<string, string> = {
  accepted: "green",
  rejected: "red",
  pending: "gold",
  unknown: "default",
  unverified: "orange",
};

const DELIVERY_KIND_KEYS: Record<string, string> = {
  flag_candidate: "g54c.result.delivery.kind.flagCandidate",
  answer: "g54c.result.delivery.kind.answer",
  submission: "g54c.result.delivery.kind.submission",
  evaluator: "g54c.result.delivery.kind.evaluator",
  repair: "g54c.result.delivery.kind.repair",
};

function compactId(value: string): string {
  const raw = String(value || "");
  if (raw.length <= 28) return raw;
  return `${raw.slice(0, 16)}…${raw.slice(-8)}`;
}

function boundedDisplay(value: string, limit = 500): string {
  return normalizeReadableText(value, limit);
}

function stringifyValue(
  value: unknown,
  L: (key: string, params?: Record<string, string | number | boolean>) => string,
  separator: string,
): string {
  if (value === null || value === undefined || value === "") return L("r3.common.notAvailable");
  if (typeof value === "boolean") return value ? L("r3.common.yes") : L("r3.common.no");
  if (Array.isArray(value)) {
    if (!value.length) return L("r3.common.notAvailable");
    return boundedDisplay(value
      .slice(0, 12)
      .map((item) => stringifyValue(item, L, separator))
      .join(separator));
  }
  if (typeof value === "string" || typeof value === "number") {
    return boundedDisplay(String(value));
  }
  try {
    return boundedDisplay(JSON.stringify(value));
  } catch {
    return boundedDisplay(String(value));
  }
}

function relationLabel(
  L: (key: string, params?: Record<string, string | number | boolean>) => string,
  value: string,
): string {
  const key = `r4.relation.${value}`;
  const label = L(key);
  return label === key ? value : label;
}

function deliveryStatusLabel(
  L: (key: string, params?: Record<string, string | number | boolean>) => string,
  status: string,
): string {
  const key = `v43.reports.delivery.status.${status}`;
  const label = L(key);
  return label === key ? status : label;
}

function deliveryKindLabel(
  L: (key: string, params?: Record<string, string | number | boolean>) => string,
  kind: string,
): string {
  const key = DELIVERY_KIND_KEYS[kind];
  return key ? L(key) : kind;
}

function FieldRows({
  values,
  group,
  limit,
}: {
  values: Record<string, unknown>;
  group: DomainResultGroup;
  limit: number;
}) {
  const { L, locale } = useI18n();
  const separator = locale === "zh-CN" ? "、" : ", ";
  const fields = orderedResultFields(values, group, limit);
  if (!fields.length) {
    return <Text type="secondary">{L("g54c.result.meta.noAttributes")}</Text>;
  }
  return (
    <div className="g54c-field-list">
      {fields.map(([key, value]) => (
        <div className="g54c-field-row" key={key}>
          <span title={key}>{runtimeV3StructuredFieldLabel(L, key)}</span>
          <strong>{observedText(stringifyValue(value, L, separator)) || L("r3.common.notAvailable")}</strong>
        </div>
      ))}
    </div>
  );
}

function AssetCard({ asset, group }: { asset: CapabilityResultAsset; group: DomainResultGroup }) {
  const { L } = useI18n();
  return (
    <article className="g54c-object-card">
      <div className="g54c-object-head">
        <Tag color="blue">{runtimeV3AssetTypeLabel(L, asset.asset_type)}</Tag>
        <Text strong copyable={{ text: asset.value }} title={asset.value}>
          {observedText(asset.value) || L("r3.common.notAvailable")}
        </Text>
        {asset.confidence !== null && asset.confidence !== undefined ? (
          <Tag>{Math.round(asset.confidence * 100)}%</Tag>
        ) : null}
      </div>
      <FieldRows values={asset.attributes || {}} group={group} limit={8} />
    </article>
  );
}

function CoverageRow({ item, group }: { item: CapabilityResultCoverage; group: DomainResultGroup }) {
  const { L } = useI18n();
  return (
    <article className="g54c-coverage-row">
      <div className="g54c-result-row-head">
        <Space wrap size={6}>
          <Tag color={COVERAGE_TONES[item.state] || "default"}>
            {L(`r4.coverage.state.${item.state}`)}
          </Tag>
          <Tag color="geekblue">{runtimeV3CoverageSurfaceLabel(L, item.surface)}</Tag>
          <Text strong>{observedText(item.subject) || L("r3.common.notAvailable")}</Text>
        </Space>
      </div>
      {item.summary ? <ReadableExcerpt text={observedText(item.summary) || item.summary} limit={320} /> : null}
      <FieldRows values={item.details || {}} group={group} limit={6} />
    </article>
  );
}

function SignalRow({ item, group }: { item: CapabilityResultSignal; group: DomainResultGroup }) {
  const { L } = useI18n();
  return (
    <article className="g54c-signal-row">
      <div className="g54c-result-row-head">
        <Space wrap size={6}>
          <code className="g54c-signal-code">{item.signal_type}</code>
          {item.confidence !== null && item.confidence !== undefined ? (
            <Tag>{Math.round(item.confidence * 100)}%</Tag>
          ) : null}
        </Space>
      </div>
      {item.summary ? <ReadableExcerpt text={observedText(item.summary) || item.summary} limit={320} /> : null}
      <FieldRows values={item.details || {}} group={group} limit={6} />
    </article>
  );
}

function RelationRow({ item }: { item: CapabilityResultRelation }) {
  const { L } = useI18n();
  return (
    <div className="g54c-relation-row">
      <div className="g54c-relation-endpoint">
        <Tag>{runtimeV3AssetTypeLabel(L, item.source_type)}</Tag>
        <Text>{observedText(item.source_value) || L("r3.common.notAvailable")}</Text>
      </div>
      <Tag color="blue" className="g54c-relation-kind">
        {relationLabel(L, item.relation_type)}
      </Tag>
      <div className="g54c-relation-endpoint">
        <Tag>{runtimeV3AssetTypeLabel(L, item.target_type)}</Tag>
        <Text>{observedText(item.target_value) || L("r3.common.notAvailable")}</Text>
      </div>
    </div>
  );
}

function DeliveryCard({ delivery }: { delivery: CapabilityResultDelivery }) {
  const { L } = useI18n();
  const answer = observedText(delivery.answer);
  return (
    <div className="g54c-delivery-card">
      <div className="g54c-result-row-head">
        <Space wrap size={6}>
          <Tag color="purple">
            {deliveryKindLabel(L, delivery.kind)}
          </Tag>
          <Tag color={DELIVERY_TONES[delivery.status] || "default"}>
            {deliveryStatusLabel(L, delivery.status)}
          </Tag>
        </Space>
      </div>
      <Descriptions
        size="small"
        column={1}
        bordered
        className="g54c-delivery-descriptions"
        items={[
          {
            key: "answer_present",
            label: L("g54c.result.delivery.answerPresent"),
            children: delivery.answer_present ? L("r3.common.yes") : L("r3.common.no"),
          },
          {
            key: "submission",
            label: L("g54c.result.delivery.submission"),
            children: observedText(delivery.submission_id) || L("r3.common.notAvailable"),
          },
          {
            key: "score",
            label: L("g54c.result.delivery.score"),
            children: delivery.score === null || delivery.score === undefined
              ? L("r3.common.notAvailable")
              : String(delivery.score),
          },
          {
            key: "answer_sha256",
            label: L("g54c.result.delivery.answerDigest"),
            children: observedText(delivery.answer_sha256) || L("r3.common.notAvailable"),
          },
        ]}
      />
      {delivery.answer_present && answer ? (
        <pre className="g54c-delivery-answer">{answer.slice(0, 2000)}</pre>
      ) : null}
    </div>
  );
}

function ResultSection({
  title,
  children,
  empty,
}: {
  title: string;
  children?: ReactNode;
  empty?: string;
}) {
  const content = Children.toArray(children).filter(Boolean);
  return (
    <section className="g54c-result-section">
      <strong>{title}</strong>
      {content.length ? content : (empty ? <Text type="secondary">{empty}</Text> : null)}
    </section>
  );
}

export function CapabilityResultPanel({
  result,
  density = "full",
  onOpen,
}: {
  result: NormalizedCapabilityResult;
  density?: "compact" | "full";
  onOpen?: () => void;
}) {
  const { L } = useI18n();
  const compact = density === "compact";
  const group = resultGroupFor(result);
  const groupMeta = DOMAIN_RESULT_GROUP_META[group];
  const metrics = [
    { key: "objects", label: L("g54c.result.metric.objects"), value: result.assets.length },
    { key: "coverage", label: L("g54c.result.metric.coverage"), value: result.coverage.length },
    { key: "signals", label: L("g54c.result.metric.signals"), value: result.signals.length },
    { key: "relations", label: L("g54c.result.metric.relations"), value: result.relations.length },
    { key: "evidence", label: L("g54c.result.metric.evidence"), value: result.evidence_ids.length },
    { key: "artifacts", label: L("g54c.result.metric.artifacts"), value: result.artifact_ids.length },
  ];
  const visibleMetrics = compact ? metrics.slice(0, 5) : metrics;
  const assetLimit = compact ? 3 : 24;
  const coverageLimit = compact ? 2 : 12;
  const signalLimit = compact ? 2 : 12;
  const relationLimit = compact ? 3 : 24;
  const shownAssets = result.assets.slice(0, assetLimit);
  const shownCoverage = result.coverage.slice(0, coverageLimit);
  const shownSignals = result.signals.slice(0, signalLimit);
  const shownRelations = result.relations.slice(0, relationLimit);
  const coverageStateCounts = result.coverage.reduce<Record<string, number>>((counts, item) => {
    counts[item.state] = (counts[item.state] || 0) + 1;
    return counts;
  }, {});
  const compactSignal = shownSignals[0] || null;
  const environment = result.environment_kind
    ? runtimeV3EnvironmentKindLabel(L, result.environment_kind)
    : result.environment_id || L("r3.common.notAvailable");

  return (
    <article className={`g54c-result-panel ${compact ? "compact" : "full"}`}>
      <header className="g54c-result-head">
        <div className="g54c-result-title">
          <Space wrap size={6}>
            <Tag color={groupMeta.color}>{domainResultGroupLabel(L, group)}</Tag>
            <strong>{runtimeV3ObservationKindLabel(L, result.result_kind)}</strong>
            <Text type="secondary">{runtimeV3CapabilityLabel(L, result.capability_id)}</Text>
          </Space>
        </div>
        <Space wrap size={6}>
          <Tag color={runtimeV3ObservationStatusTone(result.status)}>
            {runtimeV3ObservationStatusLabel(L, result.status)}
          </Tag>
          {result.unclassified ? <Tag color="orange">{L("g54c.result.state.unclassified")}</Tag> : null}
          {result.truncated ? <Tag color="gold">{L("g54c.result.state.truncated")}</Tag> : null}
          {onOpen ? (
            <button type="button" className="g54c-result-link" onClick={onOpen}>
              {L("g54c.result.openDetail")}
            </button>
          ) : null}
        </Space>
      </header>

      <div className="g54c-result-meta">
        <span><b>{L("g54c.result.meta.target")}</b> {observedText(result.target) || L("r3.common.notAvailable")}</span>
        <span><b>{L("g54c.result.meta.provider")}</b> {observedText(result.provider) || L("r3.common.notAvailable")}</span>
        <span><b>{L("g54c.result.meta.environment")}</b> {environment}</span>
        <span><b>{L("g54c.result.meta.observedAt")}</b> {formatTimestamp(result.observed_at)}</span>
        {result.duration_ms !== null && result.duration_ms !== undefined ? (
          <span><b>{L("g54c.result.meta.duration")}</b> {L("g54c.result.meta.durationMs", { value: result.duration_ms })}</span>
        ) : null}
      </div>

      <div className="g54c-result-metrics">
        {visibleMetrics.map((item) => (
          <div className="g54c-result-metric" key={item.key}>
            <span>{item.label}</span>
            <strong>{formatCount(item.value)}</strong>
          </div>
        ))}
      </div>

      {compact ? (
        <div className="g54c-result-glance">
          {result.delivery ? (
            <Tag color={DELIVERY_TONES[result.delivery.status] || "default"}>
              {deliveryKindLabel(L, result.delivery.kind)} · {deliveryStatusLabel(L, result.delivery.status)}
            </Tag>
          ) : null}
          {Object.entries(coverageStateCounts).map(([state, count]) => (
            <Tag color={COVERAGE_TONES[state] || "default"} key={state}>
              {L("g54c.result.glance.coverage", {
                state: L(`r4.coverage.state.${state}`),
                count,
              })}
            </Tag>
          ))}
          {compactSignal ? (
            <span className="g54c-result-glance-signal">
              <code>{compactSignal.signal_type}</code>
              <Text type="secondary">
                {observedText(compactSignal.summary) || compactSignal.summary || L("g54c.result.empty.signals")}
              </Text>
            </span>
          ) : null}
        </div>
      ) : null}

      <ResultSection title={L("g54c.result.section.objects")} empty={L("g54c.result.empty.objects")}>
        {shownAssets.length ? (
          <div className="g54c-object-grid">
            {shownAssets.map((asset) => (
              <AssetCard
                asset={asset}
                group={group}
                key={`${asset.asset_type}:${asset.value}`}
              />
            ))}
          </div>
        ) : undefined}
        {!compact && result.assets.length > shownAssets.length ? (
          <Text type="secondary">{L("g54c.result.meta.more", { count: result.assets.length - shownAssets.length })}</Text>
        ) : null}
      </ResultSection>

      {!compact ? (
        <>
          <ResultSection title={L("g54c.result.section.coverage")} empty={L("g54c.result.empty.coverage")}>
            {shownCoverage.length ? (
              <div className="g54c-coverage-list">
                {shownCoverage.map((item) => (
                  <CoverageRow item={item} group={group} key={`${item.surface}:${item.subject}`} />
                ))}
              </div>
            ) : undefined}
            {result.coverage.length > shownCoverage.length ? (
              <Text type="secondary">{L("g54c.result.meta.more", { count: result.coverage.length - shownCoverage.length })}</Text>
            ) : null}
          </ResultSection>

          <ResultSection title={L("g54c.result.section.signals")} empty={L("g54c.result.empty.signals")}>
            {shownSignals.length ? (
              <div className="g54c-signal-list">
                {shownSignals.map((item) => (
                  <SignalRow item={item} group={group} key={`${item.signal_type}:${item.summary}`} />
                ))}
              </div>
            ) : undefined}
            {result.signals.length > shownSignals.length ? (
              <Text type="secondary">{L("g54c.result.meta.more", { count: result.signals.length - shownSignals.length })}</Text>
            ) : null}
          </ResultSection>

          <ResultSection title={L("g54c.result.section.relations")} empty={L("g54c.result.empty.relations")}>
            {shownRelations.length ? (
              <div className="g54c-relation-list">
                {shownRelations.map((item) => (
                  <RelationRow
                    item={item}
                    key={`${item.relation_type}:${item.source_type}:${item.source_value}:${item.target_type}:${item.target_value}`}
                  />
                ))}
              </div>
            ) : undefined}
            {result.relations.length > shownRelations.length ? (
              <Text type="secondary">{L("g54c.result.meta.more", { count: result.relations.length - shownRelations.length })}</Text>
            ) : null}
          </ResultSection>
        </>
      ) : null}

      {!compact && result.delivery ? (
        <ResultSection title={L("g54c.result.section.delivery")}>
          <DeliveryCard delivery={result.delivery} />
        </ResultSection>
      ) : null}

      {!compact ? (
        <ResultSection title={L("g54c.result.section.provenance")}>
          <Descriptions
            size="small"
            column={1}
            bordered
            className="g54c-provenance-descriptions"
            items={[
              {
                key: "capability",
                label: L("g54c.result.meta.capability"),
                children: runtimeV3CapabilityLabel(L, result.capability_id),
              },
              ...(result.capability_version ? [{
                key: "capabilityVersion",
                label: L("g54c.result.meta.capabilityVersion"),
                children: <Text code>{result.capability_version}</Text>,
              }] : []),
              {
                key: "run",
                label: L("g54c.result.meta.run"),
                children: <Text code copyable={{ text: result.run_id }}>{result.run_id}</Text>,
              },
              ...(result.action_id ? [{
                key: "action",
                label: L("g54c.result.meta.action"),
                children: <Text code copyable={{ text: result.action_id }}>{result.action_id}</Text>,
              }] : []),
              {
                key: "result",
                label: L("g54c.result.meta.resultId"),
                children: <Text code copyable={{ text: result.result_id }}>{result.result_id}</Text>,
              },
              {
                key: "evidence",
                label: L("g54c.result.meta.evidence"),
                children: result.evidence_ids.length ? (
                  <Space wrap size={4}>
                    {result.evidence_ids.slice(0, 12).map((id) => (
                      <Tag title={id} key={id}>{compactId(id)}</Tag>
                    ))}
                    {result.evidence_ids.length > 12 ? <Tag>+{result.evidence_ids.length - 12}</Tag> : null}
                  </Space>
                ) : L("r3.common.notAvailable"),
              },
              {
                key: "artifacts",
                label: L("g54c.result.meta.artifacts"),
                children: result.artifact_ids.length ? (
                  <Space wrap size={4}>
                    {result.artifact_ids.slice(0, 12).map((id) => (
                      <Tag title={id} key={id}>{compactId(id)}</Tag>
                    ))}
                    {result.artifact_ids.length > 12 ? <Tag>+{result.artifact_ids.length - 12}</Tag> : null}
                  </Space>
                ) : L("r3.common.notAvailable"),
              },
              {
                key: "trust",
                label: L("g54c.result.meta.trustLevel"),
                children: result.trust_level || L("r3.common.notAvailable"),
              },
              {
                key: "redaction",
                label: L("g54c.result.meta.redactionState"),
                children: L(`g54c.result.redaction.${result.redaction_state}`),
              },
              ...(!result.delivery ? [] : [{
                key: "delivery",
                label: L("g54c.result.delivery.status"),
                children: deliveryStatusLabel(L, result.delivery.status),
              }]),
            ]}
          />
        </ResultSection>
      ) : null}

      {!compact ? (
        <Collapse
          size="small"
          items={[{
            key: "raw",
            label: L("g54c.result.technical"),
            children: (() => {
              const raw = JSON.stringify(result, null, 2);
              return <pre>{raw.length > 16000 ? `${raw.slice(0, 15999)}…` : raw}</pre>;
            })(),
          }]}
        />
      ) : null}
    </article>
  );
}

export function CapabilityResultEmpty({ title, hint }: { title: string; hint: string }) {
  return (
    <div className="g54c-result-empty">
      <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={<span><strong>{title}</strong><Text type="secondary">{hint}</Text></span>} />
    </div>
  );
}
