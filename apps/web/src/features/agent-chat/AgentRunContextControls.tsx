import { Select, Space, Typography } from "antd";

import { runtimeV3TaskTypeLabel } from "../../components/runtime-v3-format";
import { useI18n } from "../../i18n";
import type { RuntimeV3CatalogAdapter } from "../../types/runtime-v3";

const { Text } = Typography;

export type AgentTargetContext = "lab" | "live" | "competition";
export type AgentContinuityMode = "single_run" | "sustained";

export interface AgentRunContextControlsProps {
  targetContext: AgentTargetContext;
  continuityMode: AgentContinuityMode;
  adapterId: string;
  adapters: RuntimeV3CatalogAdapter[];
  loadingAdapters?: boolean;
  onTargetContextChange: (value: AgentTargetContext) => void;
  onContinuityModeChange: (value: AgentContinuityMode) => void;
  onAdapterChange: (value: string) => void;
}

export function AgentRunContextControls({
  targetContext,
  continuityMode,
  adapterId,
  adapters,
  loadingAdapters = false,
  onTargetContextChange,
  onContinuityModeChange,
  onAdapterChange,
}: AgentRunContextControlsProps) {
  const { L } = useI18n();
  return (
    <section className="r3-agent-run-context" aria-label={L("r3.agent.runContextLabel")}>
      <div className="r3-agent-run-context-copy">
        <strong>{L("r3.agent.runContextLabel")}</strong>
        <Text type="secondary">{L("r3.agent.runContextHint")}</Text>
      </div>
      <Space wrap size={[12, 8]} className="r3-agent-run-context-fields">
        <div className="r3-agent-run-context-field">
          <Text type="secondary">{L("r3.professional.fieldTargetContext")}</Text>
          <Select
            aria-label={L("r3.professional.fieldTargetContext")}
            value={targetContext}
            options={["lab", "live", "competition"].map((value) => ({
              value,
              label: L(`r3.agent.targetContext.${value}`),
            }))}
            onChange={(value) => onTargetContextChange(value as AgentTargetContext)}
          />
        </div>
        <div className="r3-agent-run-context-field">
          <Text type="secondary">{L("r3.professional.fieldContinuity")}</Text>
          <Select
            aria-label={L("r3.professional.fieldContinuity")}
            value={continuityMode}
            options={["single_run", "sustained"].map((value) => ({
              value,
              label: L(`r3.agent.continuity.${value}`),
            }))}
            onChange={(value) => onContinuityModeChange(value as AgentContinuityMode)}
          />
        </div>
        {targetContext === "competition" ? (
          <div className="r3-agent-run-context-field">
            <Text type="secondary">{L("r3.professional.fieldAdapter")}</Text>
            <Select
              aria-label={L("r3.professional.fieldAdapter")}
              loading={loadingAdapters}
              value={adapterId || undefined}
              placeholder={L("r3.agent.competitionAdapterPlaceholder")}
              options={adapters.map((adapter) => ({
                value: adapter.adapter_id,
                label: `${adapter.title || `${adapter.adapter_id}@${adapter.version}`} · ${runtimeV3TaskTypeLabel(L, adapter.task_type)}`,
              }))}
              onChange={onAdapterChange}
            />
          </div>
        ) : null}
      </Space>
      {targetContext === "live" ? (
        <Text type="warning">{L("r3.agent.liveContextHint")}</Text>
      ) : null}
      {targetContext === "competition" && !adapterId && !loadingAdapters ? (
        <Text type="warning">{L("r3.agent.competitionAdapterRequired")}</Text>
      ) : null}
      {targetContext === "competition" && adapterId ? (
        <Text type="secondary">{L("r3.agent.competitionContextHint")}</Text>
      ) : null}
    </section>
  );
}
