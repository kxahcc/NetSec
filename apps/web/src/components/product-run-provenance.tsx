import { Space, Tag, Typography } from "antd";
import type { ReactNode } from "react";

import { useI18n } from "../i18n";
import { formatCount } from "../product/number-format";
import { providerLabel } from "../product/model-route";
import type { RuntimeV3RunSummary } from "../types/runtime-v3";
import {
  runtimeV3EnvironmentKindLabel,
  runtimeV3EnvironmentProfileLabel,
  runtimeV3ContinuityModeLabel,
  runtimeV3PackLabel,
  runtimeV3ConfigurationSourceLabel,
  runtimeV3ReasoningEffortLabel,
  runtimeV3PresetLabel,
  runtimeV3RoleLabel,
  runtimeV3TargetContextLabel,
  runtimeV3TerminalReasonLabel,
} from "./runtime-v3-format";

const { Text } = Typography;

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="runtime-v3-provenance-field">
      <span>{label}</span>
      <div>{children}</div>
    </div>
  );
}

function TagList({
  values,
  empty,
  render = (value: string) => value,
}: {
  values: string[];
  empty: string;
  render?: (value: string) => string;
}) {
  if (!values.length) return <Text type="secondary">{empty}</Text>;
  return (
    <Space size={[4, 4]} wrap>
      {values.map((value, index) => <Tag key={`${value}-${index}`}>{render(value)}</Tag>)}
    </Space>
  );
}

export function ProductRunProvenance({ summary }: { summary: RuntimeV3RunSummary }) {
  const { L } = useI18n();
  const environment = summary.environment_profile
    ? runtimeV3EnvironmentProfileLabel(L, summary.environment_profile)
    : runtimeV3EnvironmentKindLabel(L, summary.environment_kind || "unknown");
  const packs = summary.capability_packs || [];
  const scopeTargets = summary.scope_targets || [];
  const resourceScopes = summary.resource_scope_targets || [];
  const materials = summary.project_materials || [];
  return (
    <div className="runtime-v3-provenance">
      <section className="runtime-v3-provenance-section">
        <h4>{L("runtimeV3.run.provenanceRuntime")}</h4>
        <div className="runtime-v3-provenance-fields">
          <Field label={L("runtimeV3.run.role")}>
            {summary.agent_role ? runtimeV3RoleLabel(L, summary.agent_role) : L("runtimeV3.run.notAvailable")}
          </Field>
          <Field label={L("runtimeV3.run.preset")}>
            {summary.preset_id ? runtimeV3PresetLabel(L, summary.preset_id) : L("runtimeV3.run.notAvailable")}
          </Field>
          <Field label={L("runtimeV3.run.profile")}>
            {summary.agent_profile_id || L("runtimeV3.run.notAvailable")}
          </Field>
          <Field label={L("runtimeV3.run.context")}>
            {runtimeV3TargetContextLabel(L, summary.target_context)} · {runtimeV3ContinuityModeLabel(L, summary.continuity_mode)}
          </Field>
          <Field label={L("runtimeV3.run.environmentProfile")}>{environment}</Field>
          <Field label={L("runtimeV3.run.environmentId")}>
            <Text code copyable={{ text: summary.environment_id || "" }}>{summary.environment_id || L("runtimeV3.run.notAvailable")}</Text>
          </Field>
          <Field label={L("runtimeV3.run.adapter")}>
            {summary.adapter_id || L("runtimeV3.run.notAvailable")}
          </Field>
          <Field label={L("runtimeV3.run.provider")}>
            <span title={summary.provider_identity || undefined}>
              {summary.provider_identity
                ? providerLabel(summary.provider_identity)
                : L("runtimeV3.run.notAvailable")}
            </span>
          </Field>
          <Field label={L("runtimeV3.run.model")}>
            {summary.model_identity || L("runtimeV3.run.notAvailable")}
          </Field>
          <Field label={L("runtimeV3.run.reasoningEffort")}>
            {summary.reasoning_effort
              ? runtimeV3ReasoningEffortLabel(L, summary.reasoning_effort)
              : L("runtimeV3.run.notAvailable")}
          </Field>
          <Field label={L("runtimeV3.run.modelSource")}>
            {runtimeV3ConfigurationSourceLabel(L, summary.model_selection_source)}
          </Field>
          <Field label={L("runtimeV3.run.reasoningSource")}>
            {runtimeV3ConfigurationSourceLabel(L, summary.reasoning_selection_source)}
          </Field>
          <Field label={L("runtimeV3.run.budgetPolicy")}>
            {summary.max_cost_usd != null
              || summary.max_uncached_tokens != null
              || summary.max_tool_calls != null
              || summary.max_total_tokens != null
              || Boolean(summary.max_steps)
              ? [
                  summary.max_cost_usd != null
                    ? L("runtimeV3.run.budgetCost", { value: summary.max_cost_usd })
                    : "",
                  summary.max_uncached_tokens != null
                    ? L("runtimeV3.run.budgetUncached", { value: summary.max_uncached_tokens })
                    : "",
                  summary.max_tool_calls != null
                    ? L("runtimeV3.run.budgetTools", { value: summary.max_tool_calls })
                    : "",
                  summary.max_total_tokens != null
                    ? `${L("runtimeV3.run.budgetTotalTokens")} ${formatCount(summary.max_total_tokens)}`
                    : "",
                  summary.max_steps
                    ? `${L("runtimeV3.run.budgetSteps")} ${formatCount(summary.max_steps)}`
                    : "",
                ].filter(Boolean).join(" · ")
              : L("runtimeV3.run.notAvailable")}
          </Field>
        </div>
      </section>

      <section className="runtime-v3-provenance-section">
        <h4>{L("runtimeV3.run.provenanceBoundary")}</h4>
        <Field label={L("runtimeV3.run.packs")}>
          <TagList values={packs} empty={L("runtimeV3.run.notAvailable")} render={(value) => runtimeV3PackLabel(L, value)} />
        </Field>
        <Field label={L("runtimeV3.run.scopeTargets")}>
          <TagList values={scopeTargets} empty={L("runtimeV3.run.notAvailable")} />
        </Field>
        <Field label={L("runtimeV3.run.resourceScope")}>
          <TagList values={resourceScopes} empty={L("runtimeV3.run.notAvailable")} />
        </Field>
        <Field label={L("runtimeV3.run.taskPackage")}>
          {summary.task_package || L("runtimeV3.run.notAvailable")}
        </Field>
        <Field label={L("runtimeV3.run.projectMaterials")}>
          {materials.length
            ? <TagList values={materials.map((item) => `${item.name} → ${item.workspace_path}`)} empty={L("runtimeV3.run.notAvailable")} />
            : <Text type="secondary">{L("runtimeV3.run.notAvailable")}</Text>}
        </Field>
      </section>

      <section className="runtime-v3-provenance-section runtime-v3-provenance-audit">
        <h4>{L("runtimeV3.run.provenanceAudit")}</h4>
        <div className="runtime-v3-provenance-fields">
          <Field label={L("runtimeV3.run.runId")}>
            <Text code copyable={{ text: summary.run_id }}>{summary.run_id}</Text>
          </Field>
          <Field label={L("runtimeV3.run.taskId")}>
            <Text code copyable={{ text: summary.task_id }}>{summary.task_id || L("runtimeV3.run.notAvailable")}</Text>
          </Field>
          <Field label={L("runtimeV3.run.terminalReason")}>
            {summary.terminal_reason
              ? runtimeV3TerminalReasonLabel(L, summary.terminal_reason)
              : L("runtimeV3.run.notAvailable")}
          </Field>
          <Field label={L("runtimeV3.run.metricRevision")}>{summary.revision}</Field>
          <Field label={L("runtimeV3.run.metricContractFailures")}>{summary.contract_failure_count || 0}</Field>
          <Field label={L("runtimeV3.run.metricDuplicateActions")}>{summary.duplicate_action_count || 0}</Field>
        </div>
      </section>
    </div>
  );
}
