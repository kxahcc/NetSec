import { Alert, Descriptions, Empty, Space, Tag, Typography } from "antd";

import { useI18n } from "../i18n";
import { formatCount } from "../product/number-format";
import type { RuntimeV3RunViewModel } from "../types/runtime-v3";
import { runtimeV3CachePercent, runtimeV3EnvironmentKindLabel, runtimeV3PackLabel } from "./runtime-v3-format";

const { Text } = Typography;

export function ProductContextInspector({ view }: { view: RuntimeV3RunViewModel | null }) {
  const { L } = useI18n();
  if (!view) {
    return <Alert type="info" showIcon message={L("r3.agent.contextNoRun")} />;
  }
  const summary = view.summary;
  const metrics = view.harness_metrics;
  const notCollected = L("r3.agent.contextNotCollected");
  const cacheRate = runtimeV3CachePercent(
    Number(summary.prompt_tokens || 0),
    Number(summary.cached_prompt_tokens || 0),
    Number(summary.cache_hit_rate || 0),
  );
  const activeTools = metrics?.active_tools;
  const context = metrics?.context;
  const memory = metrics?.memory;
  const delegation = metrics?.delegation;
  const hasContextMetrics = Boolean(metrics && context && context.samples > 0);
  const cacheSamples = metrics?.cache?.measured_samples;
  const hasCacheSample = cacheSamples === undefined
    ? Number(summary.prompt_tokens || 0) > 0
    : cacheSamples > 0;
  const modelIdentity = [summary.provider_identity, summary.model_identity].filter(Boolean).join(" / ");
  const capabilityPacks = summary.capability_packs || [];
  return (
    <div className="r3-context-inspector">
      <Descriptions size="small" column={1} bordered>
        <Descriptions.Item label={L("r3.agent.contextModel")}>
          {modelIdentity || notCollected}
        </Descriptions.Item>
        <Descriptions.Item label={L("r3.agent.contextTokens")}>
          {hasCacheSample
            ? L("r3.agent.contextTokensValue", {
              prompt: formatCount(Number(summary.prompt_tokens || 0)),
              cached: formatCount(Number(summary.cached_prompt_tokens || 0)),
              uncached: formatCount(Number(summary.uncached_prompt_tokens || 0)),
              completion: formatCount(Number(summary.completion_tokens || 0)),
            })
            : notCollected}
        </Descriptions.Item>
        <Descriptions.Item label={L("r3.agent.contextPacks")}>
          {capabilityPacks.length ? (
            <Space wrap size={4}>
              {capabilityPacks.slice(0, 8).map((pack) => <Tag key={pack}>{runtimeV3PackLabel(L, pack)}</Tag>)}
              {capabilityPacks.length > 8 ? <Tag>+{capabilityPacks.length - 8}</Tag> : null}
            </Space>
          ) : <Text type="secondary">{L("r3.common.notAvailable")}</Text>}
        </Descriptions.Item>
        <Descriptions.Item label={L("r3.agent.contextEnvironment")}>
          {summary.environment_id || L("r3.common.notAvailable")}
          {summary.environment_kind ? ` · ${runtimeV3EnvironmentKindLabel(L, summary.environment_kind)}` : ""}
        </Descriptions.Item>
        <Descriptions.Item label={L("r3.agent.contextObservations")}>{formatCount(summary.observation_count || 0)}</Descriptions.Item>
        <Descriptions.Item label={L("r3.agent.contextEvidence")}>{formatCount(summary.evidence_count || 0)}</Descriptions.Item>
        <Descriptions.Item label={L("r3.agent.contextCache")}>
          {hasCacheSample ? `${cacheRate}%` : notCollected}
        </Descriptions.Item>
        <Descriptions.Item label={L("r3.agent.contextActiveTools")}>
          {activeTools?.samples
            ? `${activeTools.mean_active_tools ?? 0} / max ${activeTools.max_active_tools ?? 0}`
            : notCollected}
        </Descriptions.Item>
        <Descriptions.Item label={L("r3.agent.contextStablePrefix")}>
          {hasContextMetrics ? context?.stable_prefix_changes : notCollected}
        </Descriptions.Item>
        <Descriptions.Item label={L("r3.agent.contextCompactions")}>
          {hasContextMetrics ? context?.compaction_count : notCollected}
        </Descriptions.Item>
        <Descriptions.Item label={L("r3.agent.contextMemory")}>
          {metrics && memory ? memory.recall_samples : notCollected}
        </Descriptions.Item>
        <Descriptions.Item label={L("r3.agent.contextDelegation")}>
          {metrics && delegation
            ? L("r3.agent.contextDelegationValue", {
              requests: delegation.requests,
              completed: delegation.completed,
              failed: delegation.failed,
              depth: delegation.max_depth,
            })
            : notCollected}
        </Descriptions.Item>
      </Descriptions>
      {!metrics ? (
        <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("r3.agent.contextNotCollected")} />
      ) : null}
    </div>
  );
}
