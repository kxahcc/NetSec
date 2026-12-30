import { Alert, Select, Space, Switch, Typography } from "antd";

import { runtimeV3TaskTypeLabel } from "../../components/runtime-v3-format";
import { useI18n } from "../../i18n";
import type { RuntimeV3CatalogAdapter } from "../../types/runtime-v3";
import { TaskRunConfigurationFields, type TaskRunConfigurationFieldsProps } from "../task-config/TaskRunConfigurationFields";

const { Text } = Typography;

export type AgentTargetContext = "lab" | "live" | "competition";
export type AgentContinuityMode = "single_run" | "sustained";

export interface AgentRunContextControlsProps {
  targetContext: AgentTargetContext;
  continuityMode: AgentContinuityMode;
  adapterId: string;
  adapters: RuntimeV3CatalogAdapter[];
  loadingAdapters?: boolean;
  blocked?: boolean;
  hasProject?: boolean;
  overrideOnly?: boolean;
  onOverrideOnlyChange?: (checked: boolean) => void;
  taskConfig?: TaskRunConfigurationFieldsProps;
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
  hasProject = false,
  overrideOnly = false,
  onOverrideOnlyChange,
  taskConfig,
  onTargetContextChange,
  onContinuityModeChange,
  onAdapterChange,
}: AgentRunContextControlsProps) {
  const { L } = useI18n();
  const adapter = adapters.find((item) => item.adapter_id === adapterId);
  const summaryParts = [
    L(`r3.agent.targetContext.${targetContext}`),
    L(`r3.agent.continuity.${continuityMode}`),
    targetContext === "competition"
      ? adapter?.title || adapterId || L("r3.agent.competitionAdapterPlaceholder")
      : "",
  ].filter(Boolean);
  return (
    <details className="r3-agent-run-context">
      <summary className="r3-agent-run-context-summary">
        <span className="r3-agent-run-context-copy">
          <strong>{L("r3.agent.runContextLabel")}</strong>
          <Text type="secondary">{summaryParts.join(" · ")}</Text>
        </span>
        <span className="r3-agent-run-context-chevron" aria-hidden="true">⌄</span>
      </summary>
      <div className="r3-agent-run-context-content">
        <div className="r3-agent-run-context-copy">
          <Text type="secondary">{L("r3.agent.runContextHint")}</Text>
        </div>
        <div className="r3-agent-run-override-mode">
          <Space size={8}>
            <Switch
              size="small"
              checked={overrideOnly}
              disabled={!hasProject}
              aria-label={L("r3.agent.overrideOnly")}
              onChange={(checked) => onOverrideOnlyChange?.(checked)}
            />
            <Text strong>{L("r3.agent.overrideOnly")}</Text>
          </Space>
          <Text type="secondary">
            {overrideOnly ? L("r3.agent.overrideHint") : L("r3.agent.sessionDefaultHint")}
          </Text>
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
        {taskConfig ? <TaskRunConfigurationFields {...taskConfig} /> : null}
        {hasProject && taskConfig && !taskConfig.loading && !taskConfig.environments.length ? (
          <Alert type="warning" showIcon title={L("r3.taskConfig.noEnvironment")} />
        ) : null}
        {targetContext === "live" ? (
          <Text type="warning">{L("r3.agent.liveContextHint")}</Text>
        ) : null}
        {targetContext === "competition" && !adapterId && !loadingAdapters ? (
          <Text type="warning">{L("r3.agent.competitionAdapterRequired")}</Text>
        ) : null}
        {targetContext === "competition" && adapterId ? (
          <Text type="secondary">{L("r3.agent.competitionContextHint")}</Text>
        ) : null}
      </div>
    </details>
  );
}
