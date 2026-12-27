import { Form, InputNumber, Select, Typography } from "antd";

import { useI18n } from "../../i18n";
import type {
  ProductMemoryMode,
  ProductMemoryPolicy,
} from "../../types/product-v3";

const { Text } = Typography;

export const DEFAULT_PROJECT_MEMORY_POLICY: ProductMemoryPolicy = {
  mode: "read_write",
  max_records: 8,
  working_ttl_seconds: 86_400,
  work_session_ttl_seconds: 2_592_000,
  project_ttl_seconds: 15_552_000,
};

function ttlHours(seconds: number): number {
  return Math.max(0.02, Number((seconds / 3600).toFixed(3)));
}

export function ProjectMemoryPolicyFields() {
  const { L } = useI18n();
  const form = Form.useFormInstance();
  const watched = Form.useWatch("memory_policy", form) as
    | ProductMemoryPolicy
    | undefined;
  const policy = watched || DEFAULT_PROJECT_MEMORY_POLICY;
  const update = (patch: Partial<ProductMemoryPolicy>) => {
    form.setFieldValue("memory_policy", { ...policy, ...patch });
  };

  return (
    <div className="r3-project-model-policy">
      <div className="r3-project-form-grid">
        <label className="task-config-field">
          <span>{L("r3.projects.memory.mode")}</span>
          <Select
            value={policy.mode}
            options={(["read_write", "read", "disabled"] as ProductMemoryMode[]).map((value) => ({
              value,
              label: L(`r3.projects.memory.mode.${value}`),
            }))}
            onChange={(mode) => update({ mode })}
          />
        </label>
        <label className="task-config-field">
          <span>{L("r3.projects.memory.maxRecords")}</span>
          <InputNumber
            min={0}
            max={100}
            precision={0}
            style={{ width: "100%" }}
            value={policy.max_records}
            onChange={(value) => update({ max_records: Number(value || 0) })}
          />
        </label>
        <label className="task-config-field">
          <span>{L("r3.projects.memory.workingTtl")}</span>
          <InputNumber
            min={0.02}
            max={8760}
            step={1}
            precision={2}
            addonAfter={L("r3.projects.memory.hours")}
            style={{ width: "100%" }}
            value={ttlHours(policy.working_ttl_seconds)}
            onChange={(value) => update({
              working_ttl_seconds: Math.max(60, Math.round(Number(value || 0.02) * 3600)),
            })}
          />
        </label>
        <label className="task-config-field">
          <span>{L("r3.projects.memory.sessionTtl")}</span>
          <InputNumber
            min={0.02}
            max={8760}
            step={1}
            precision={2}
            addonAfter={L("r3.projects.memory.hours")}
            style={{ width: "100%" }}
            value={ttlHours(policy.work_session_ttl_seconds)}
            onChange={(value) => update({
              work_session_ttl_seconds: Math.max(60, Math.round(Number(value || 0.02) * 3600)),
            })}
          />
        </label>
        <label className="task-config-field">
          <span>{L("r3.projects.memory.projectTtl")}</span>
          <InputNumber
            min={0.02}
            max={8760}
            step={1}
            precision={2}
            addonAfter={L("r3.projects.memory.hours")}
            style={{ width: "100%" }}
            value={ttlHours(policy.project_ttl_seconds)}
            onChange={(value) => update({
              project_ttl_seconds: Math.max(60, Math.round(Number(value || 0.02) * 3600)),
            })}
          />
        </label>
      </div>
      <Text type="secondary">{L("r3.projects.memory.policyHint")}</Text>
    </div>
  );
}
