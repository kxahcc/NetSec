import { Alert, Descriptions, Empty, Space, Tag, Typography } from "antd";

import { useI18n } from "../i18n";
import { providerLabel } from "../product/model-route";
import { formatCount } from "../product/number-format";
import type { RuntimeV3RunViewModel } from "../types/runtime-v3";
import {
  runtimeV3CachePercent,
  runtimeV3EnvironmentKindLabel,
  runtimeV3EnvironmentProfileLabel,
  runtimeV3PackLabel,
} from "./runtime-v3-format";
import { ProductContextHarnessDiagnostics } from "./product-context-harness-diagnostics";

const { Text } = Typography;

export function ProductContextInspector({ view }: { view: RuntimeV3RunViewModel | null }) {
  const { L } = useI18n();
  if (!view) {
    return <Alert type="info" showIcon message={L("r3.agent.contextNoRun")} />;
  }
  const summary = view.summary;
  const metrics = view.harness_metrics;
  const notCollected = L("r3.agent.contextNotCollected");
  const measuredCacheRate = metrics?.cache?.overall_cache_hit_rate;
  const cacheRate = measuredCacheRate !== null && measuredCacheRate !== undefined
    ? Math.round(measuredCacheRate * 1000) / 10
    : runtimeV3CachePercent(
      Number(summary.prompt_tokens || 0),
      Number(summary.cached_prompt_tokens || 0),
      Number(summary.cache_hit_rate || 0),
    );
  const activeTools = metrics?.active_tools;
  const context = metrics?.context;
  const memory = metrics?.memory;
  const delegation = metrics?.delegation;
  const recovery = metrics?.recovery;
  const hasContextMetrics = Boolean(metrics && context && context.samples > 0);
  const cacheSamples = metrics?.cache?.measured_samples;
  const hasCacheSample = metrics
    ? Boolean(cacheSamples && cacheSamples > 0 && measuredCacheRate !== null && measuredCacheRate !== undefined)
    : Number(summary.prompt_tokens || 0) > 0;
  const steadySamples = metrics?.cache?.steady_state_samples || 0;
  const steadyRate = metrics?.cache?.steady_state_cache_hit_rate;
  const modelIdentity = [
    summary.provider_identity ? providerLabel(summary.provider_identity) : "",
    summary.model_identity,
  ].filter(Boolean).join(" / ");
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
          {summary.environment_profile
            ? runtimeV3EnvironmentProfileLabel(L, summary.environment_profile)
            : summary.environment_kind
              ? runtimeV3EnvironmentKindLabel(L, summary.environment_kind)
              : L("r3.common.notAvailable")}
        </Descriptions.Item>
        <Descriptions.Item label={L("r3.agent.contextObservations")}>{formatCount(summary.observation_count || 0)}</Descriptions.Item>
        <Descriptions.Item label={L("r3.agent.contextEvidence")}>{formatCount(summary.evidence_count || 0)}</Descriptions.Item>
        <Descriptions.Item label={L("r3.agent.contextCache")}>
          {hasCacheSample ? `${cacheRate}%` : notCollected}
          {steadySamples > 0 && steadyRate !== null && steadyRate !== undefined
            ? ` · ${L("analytics.cacheScopeSteady")} ${Math.round(steadyRate * 1000) / 10}%`
            : ""}
          {metrics?.cache?.missing_telemetry_samples
            ? ` · ${L("analytics.harnessCacheMissing")} ${formatCount(metrics.cache.missing_telemetry_samples)}`
            : ""}
        </Descriptions.Item>
        <Descriptions.Item label={L("r3.agent.contextActiveTools")}>
          {activeTools?.samples
            ? L("r3.agent.contextActiveToolsValue", {
              mean: activeTools.mean_active_tools ?? 0,
              max: activeTools.max_active_tools ?? 0,
            })
            : notCollected}
        </Descriptions.Item>
        <Descriptions.Item label={L("r3.agent.contextStablePrefix")}>
          {hasContextMetrics ? context?.stable_prefix_changes : notCollected}
        </Descriptions.Item>
        <Descriptions.Item label={L("analytics.harnessContextSamples")}>
          {hasContextMetrics
            ? `${formatCount(context?.samples || 0)} · ${L("analytics.harnessContextMissing")} ${formatCount(context?.missing_samples || 0)}`
            : notCollected}
        </Descriptions.Item>
        <Descriptions.Item label={L("r3.agent.contextCompactions")}>
          {hasContextMetrics ? context?.compaction_count : notCollected}
        </Descriptions.Item>
        <Descriptions.Item label={L("r3.agent.contextMemory")}>
          {metrics && memory
            ? `${formatCount(memory.recall_samples)} · ${L("analytics.harnessMemoryViolations")} ${formatCount(memory.scope_violation_count)}`
            : notCollected}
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
        <Descriptions.Item label={L("analytics.harnessRecoveryResume")}>
          {metrics && recovery
            ? `${formatCount(recovery.resume_count)} · ${L("analytics.harnessReplayedPending")} ${formatCount(recovery.replayed_pending_action_count)} · ${L("analytics.harnessCleanupUnverified")} ${formatCount(recovery.cleanup_unverified_terminal_events)}`
            : notCollected}
        </Descriptions.Item>
      </Descriptions>
      <ProductContextHarnessDiagnostics metrics={metrics} />
      {!metrics ? (
        <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("r3.agent.contextNotCollected")} />
      ) : null}
    </div>
  );
}
