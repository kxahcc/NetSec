import { Button, Empty, Segmented, Tag, Typography } from "antd";

import { useI18n } from "../i18n";
import { formatCount } from "../product/number-format";
import type {
  ProjectAnalyticsAnomaly,
  ProjectRunAnalyticsView,
  RuntimeV3HarnessMetrics,
} from "../types/runtime-v3";

const { Text } = Typography;

export type AnalyticsCacheMode = "cumulative" | "steady";

function rateLabel(value: number | null, missing: string): string {
  if (value === null) return missing;
  return `${Math.round(value * 1000) / 10}%`;
}

function gateLabel(L: (key: string) => string, gateId: string): string {
  if (!gateId) return L("runtimeV3.run.notAvailable");
  const key = `analytics.gate.${gateId}`;
  const label = L(key);
  return label === key ? L("analytics.gate.unknown") : label;
}

function anomalyLabel(L: (key: string) => string, kind: string): string {
  const key = `analytics.anomaly.${kind}`;
  const label = L(key);
  return label === key ? L("runtimeV3.run.notAvailable") : label;
}

function severityColor(severity: ProjectAnalyticsAnomaly["severity"]): string {
  if (severity === "error") return "red";
  if (severity === "warning") return "orange";
  return "blue";
}

function observedLabel(L: (key: string, params?: Record<string, string | number>) => string, anomaly: ProjectAnalyticsAnomaly): string {
  if (anomaly.observed === null) return "";
  const value = anomaly.unit === "ratio"
    ? rateLabel(anomaly.observed, L("r3.agent.contextNotCollected"))
    : formatCount(anomaly.observed);
  const threshold = anomaly.threshold === null
    ? ""
    : anomaly.unit === "ratio"
      ? rateLabel(anomaly.threshold, L("r3.agent.contextNotCollected"))
      : formatCount(anomaly.threshold);
  return [
    L("analytics.anomalyObserved", { value }),
    threshold ? L("analytics.anomalyThreshold", { value: threshold }) : "",
  ].filter(Boolean).join(" · ");
}

export function ProjectAnalyticsInsights({
  analytics,
  cacheMode,
  onCacheModeChange,
  onSelectRun,
}: {
  analytics: ProjectRunAnalyticsView | null;
  cacheMode: AnalyticsCacheMode;
  onCacheModeChange: (mode: AnalyticsCacheMode) => void;
  onSelectRun: (runId: string) => void;
}) {
  const { L } = useI18n();
  if (!analytics) {
    return (
      <section className="panel runtime-v3-analytics-insights">
        <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("r3.state.loadingTitle")} />
      </section>
    );
  }
  const harness = analytics.harness;
  const notCollected = L("r3.agent.contextNotCollected");
  const selectedCache = cacheMode === "steady"
    ? harness.steady_state_cache_hit_rate
    : harness.overall_cache_hit_rate;
  return (
    <>
      <section className="panel runtime-v3-analytics-insights">
        <div className="runtime-v3-analytics-section-head">
          <div>
            <p className="eyebrow">{L("analytics.projectScopeLabel")}</p>
            <h2>{L("analytics.harnessTitle")}</h2>
            <Text type="secondary">{L("analytics.harnessHint")}</Text>
          </div>
          <Segmented
            value={cacheMode}
            onChange={(value) => onCacheModeChange(value as AnalyticsCacheMode)}
            options={[
              { label: L("analytics.cacheScopeCumulative"), value: "cumulative" },
              { label: L("analytics.cacheScopeSteady"), value: "steady" },
            ]}
          />
        </div>
        <div className="runtime-v3-harness-grid">
          <HarnessMetric
            label={L("analytics.harnessPassedRuns")}
            value={formatCount(harness.harness_passed_runs)}
            hint={`${L("analytics.harnessFailedRuns")} ${formatCount(harness.harness_failed_runs)} · ${L("analytics.harnessIncompleteRuns")} ${formatCount(harness.harness_incomplete_runs)}`}
          />
          <HarnessMetric
            label={cacheMode === "steady" ? L("analytics.cacheScopeSteady") : L("analytics.cacheScopeCumulative")}
            value={rateLabel(selectedCache, notCollected)}
            hint={`${L("analytics.harnessCacheSamples")} ${formatCount(harness.cache_measured_samples)} · ${L("analytics.harnessCacheMissing")} ${formatCount(harness.cache_missing_samples)}`}
            tone={selectedCache !== null && selectedCache < 0.9 ? "warn" : selectedCache === null ? "default" : "ok"}
          />
          <HarnessMetric
            label={L("analytics.harnessContextSamples")}
            value={formatCount(harness.context_samples)}
            hint={`${L("analytics.harnessStablePrefix")} ${formatCount(harness.stable_prefix_changes)} · ${L("analytics.harnessCompactions")} ${formatCount(harness.compaction_count)}`}
          />
          <HarnessMetric
            label={L("analytics.harnessDelegationRequests")}
            value={formatCount(harness.delegation_requests)}
            hint={`${L("analytics.harnessDelegationCompleted")} ${formatCount(harness.delegation_completed)} · ${L("analytics.harnessDelegationBlocked")} ${formatCount(harness.delegation_blocked)} · ${L("analytics.harnessDelegationFailed")} ${formatCount(harness.delegation_failed)}`}
          />
          <HarnessMetric
            label={L("analytics.harnessMemoryRecall")}
            value={formatCount(harness.memory_recall_samples)}
            hint={`${L("analytics.harnessMemoryViolations")} ${formatCount(harness.memory_scope_violation_count)}`}
            tone={harness.memory_scope_violation_count ? "danger" : "default"}
          />
          <HarnessMetric
            label={L("analytics.harnessRecoveryResume")}
            value={formatCount(harness.recovery_resume_count)}
            hint={`${L("analytics.harnessRecoveryTool")} ${formatCount(harness.tool_recovery_count)} · ${L("analytics.harnessRecoveryDelegation")} ${formatCount(harness.delegation_recovery_count)} · ${L("analytics.harnessRecoveryEvaluator")} ${formatCount(harness.evaluator_recovery_count)}`}
            tone={harness.replayed_pending_action_count || harness.cleanup_unverified_count ? "danger" : "default"}
          />
        </div>
      </section>
      <section className="panel runtime-v3-analytics-insights">
        <div className="runtime-v3-analytics-section-head">
          <div>
            <p className="eyebrow">{L("analytics.projectScopeLabel")}</p>
            <h2>{L("analytics.anomalyTitle")}</h2>
          </div>
        </div>
        {analytics.anomalies.length ? (
          <div className="runtime-v3-anomaly-grid">
            {analytics.anomalies.map((anomaly) => (
              <article className={`runtime-v3-anomaly-card ${anomaly.severity}`} key={anomaly.anomaly_id}>
                <div className="runtime-v3-anomaly-head">
                  <strong>{anomalyLabel(L, anomaly.kind)}</strong>
                  <Tag color={severityColor(anomaly.severity)}>
                    {L(`analytics.anomalySeverity.${anomaly.severity}`)}
                  </Tag>
                </div>
                <Text>{L("analytics.anomalyRunsAffected", { count: anomaly.count })}</Text>
                {anomaly.gate_id ? (
                  <Text type="secondary">{L("analytics.anomalyGate", { gate: gateLabel(L, anomaly.gate_id) })}</Text>
                ) : null}
                {observedLabel(L, anomaly) ? <Text type="secondary">{observedLabel(L, anomaly)}</Text> : null}
                {anomaly.run_ids.length ? (
                  <Button
                    size="small"
                    type="link"
                    onClick={() => onSelectRun(anomaly.run_ids[0])}
                  >
                    {L("analytics.anomalySelectRun")}
                  </Button>
                ) : null}
              </article>
            ))}
          </div>
        ) : <Text type="secondary">{L("analytics.anomalyEmpty")}</Text>}
      </section>
    </>
  );
}

export function RunHarnessMetricsCard({ metrics }: { metrics: RuntimeV3HarnessMetrics | null | undefined }) {
  const { L } = useI18n();
  if (!metrics) {
    return (
      <Empty
        image={Empty.PRESENTED_IMAGE_SIMPLE}
        description={L("r3.agent.contextNotCollected")}
      />
    );
  }
  const notCollected = L("r3.agent.contextNotCollected");
  const cacheMeasured = metrics.cache.measured_samples > 0;
  const steadyMeasured = metrics.cache.steady_state_samples > 0;
  return (
    <div className="runtime-v3-run-harness-grid">
      <HarnessMetric
        label={L("analytics.harnessContextSamples")}
        value={formatCount(metrics.context.samples)}
        hint={`${L("analytics.harnessStablePrefix")} ${formatCount(metrics.context.stable_prefix_changes)} · ${L("analytics.harnessCompactions")} ${formatCount(metrics.context.compaction_count)}`}
      />
      <HarnessMetric
        label={L("analytics.cacheScopeCumulative")}
        value={rateLabel(cacheMeasured ? metrics.cache.overall_cache_hit_rate : null, notCollected)}
        hint={`${L("analytics.cacheScopeSteady")} ${rateLabel(steadyMeasured ? metrics.cache.steady_state_cache_hit_rate : null, L("analytics.cacheSteadyUnavailable"))}`}
      />
      <HarnessMetric
        label={L("analytics.harnessDelegationRequests")}
        value={formatCount(metrics.delegation.requests)}
        hint={`${L("analytics.harnessDelegationCompleted")} ${formatCount(metrics.delegation.completed)} · ${L("analytics.harnessDelegationBlocked")} ${formatCount(metrics.delegation.blocked)}`}
      />
      <HarnessMetric
        label={L("analytics.harnessMemoryRecall")}
        value={formatCount(metrics.memory.recall_samples)}
        hint={`${L("analytics.harnessMemoryViolations")} ${formatCount(metrics.memory.scope_violation_count)}`}
        tone={metrics.memory.scope_violation_count ? "danger" : "default"}
      />
      <HarnessMetric
        label={L("analytics.harnessRecoveryResume")}
        value={formatCount(metrics.recovery.resume_count)}
        hint={`${L("analytics.harnessReplayedPending")} ${formatCount(metrics.recovery.replayed_pending_action_count)} · ${L("analytics.harnessCleanupUnverified")} ${formatCount(metrics.recovery.cleanup_unverified_terminal_events)}`}
        tone={metrics.recovery.replayed_pending_action_count || metrics.recovery.cleanup_unverified_terminal_events ? "danger" : "default"}
      />
    </div>
  );
}

function HarnessMetric({
  label,
  value,
  hint,
  tone = "default",
}: {
  label: string;
  value: string;
  hint?: string;
  tone?: "default" | "ok" | "warn" | "danger";
}) {
  return (
    <div className={`runtime-v3-harness-metric ${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
      {hint ? <small>{hint}</small> : null}
    </div>
  );
}
