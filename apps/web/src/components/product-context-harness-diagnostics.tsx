import { Descriptions } from "antd";

import { useI18n } from "../i18n";
import { formatCount } from "../product/number-format";
import type { RuntimeV3HarnessMetrics } from "../types/runtime-v3";
import { runtimeV3CapabilityLabel } from "./runtime-v3-format";

export function ProductContextHarnessDiagnostics({
  metrics,
}: {
  metrics: RuntimeV3HarnessMetrics | null | undefined;
}) {
  const { L } = useI18n();
  const notCollected = L("r3.agent.contextNotCollected");
  if (!metrics) return null;

  const context = metrics.context;
  const activeTools = metrics.active_tools;
  const latency = metrics.tool_latency;
  const hasContextMetrics = context.samples > 0;
  return (
    <section className="r3-context-harness-diagnostics">
      <strong>{L("analytics.harnessDiagnostics")}</strong>
      <Descriptions size="small" column={1} bordered>
        <Descriptions.Item label={L("analytics.harnessActiveTools")}>
          {activeTools.samples
            ? `${L("analytics.harnessResidentTools")} ${activeTools.min_resident_tools ?? 0}–${activeTools.max_resident_tools ?? 0} · ${L("analytics.harnessToolSurfaces")} ${formatCount(activeTools.tool_surface_changes)}`
            : notCollected}
        </Descriptions.Item>
        <Descriptions.Item label={L("analytics.harnessContextWatermark")}>
          {hasContextMetrics
            ? `${context.max_prompt_tokens == null ? notCollected : formatCount(context.max_prompt_tokens)} / ${context.watermark_tokens == null ? notCollected : formatCount(context.watermark_tokens)} · ${L("analytics.harnessContextWindow")} ${context.window_tokens == null ? notCollected : formatCount(context.window_tokens)} · ${L("analytics.harnessContextOverWatermark")} ${formatCount(context.over_watermark_samples)} · ${L("analytics.harnessContextHistory")} ${formatCount(context.max_history_entries)} · ${L("analytics.harnessContextPointers")} ${formatCount(context.max_evidence_pointers)}`
            : notCollected}
        </Descriptions.Item>
        <Descriptions.Item label={L("analytics.harnessCompactionRetained")}>
          {hasContextMetrics
            ? `${context.max_compaction_retained_ratio == null ? notCollected : `${Math.round(context.max_compaction_retained_ratio * 1000) / 10}%`} · ${L("analytics.harnessCompactionOverrun")} ${formatCount(context.compaction_target_overrun_count)}`
            : notCollected}
        </Descriptions.Item>
        <Descriptions.Item label={L("analytics.harnessToolLatency")}>
          {latency.samples
            ? `${latency.p95_ms == null ? notCollected : `${formatCount(latency.p95_ms)} ms`} · ${L("analytics.harnessToolLatencyMean")} ${latency.mean_ms == null ? notCollected : `${formatCount(latency.mean_ms)} ms`} · ${L("analytics.harnessToolLatencyMax")} ${latency.max_ms == null ? notCollected : `${formatCount(latency.max_ms)} ms`} · ${L("analytics.harnessToolSlowest")} ${latency.slowest_capability_id ? runtimeV3CapabilityLabel(L, latency.slowest_capability_id) : notCollected}`
            : notCollected}
        </Descriptions.Item>
      </Descriptions>
    </section>
  );
}
