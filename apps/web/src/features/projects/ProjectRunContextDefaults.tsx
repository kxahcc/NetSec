import { Form, Select } from "antd";

import { useI18n } from "../../i18n";

export function ProjectRunContextDefaults() {
  const { L } = useI18n();
  return (
    <>
      <Form.Item
        name="default_target_context"
        label={L("r3.projects.fieldDefaultTargetContext")}
        extra={L("r3.projects.fieldDefaultTargetContextHint")}
      >
        <Select
          options={["lab", "live", "competition"].map((value) => ({
            value,
            label: L(`r3.professional.targetContext.${value}`),
          }))}
        />
      </Form.Item>
      <Form.Item
        name="default_continuity_mode"
        label={L("r3.projects.fieldDefaultContinuity")}
        extra={L("r3.projects.fieldDefaultContinuityHint")}
      >
        <Select
          options={["single_run", "sustained"].map((value) => ({
            value,
            label: L(`r3.professional.continuity.${value}`),
          }))}
        />
      </Form.Item>
    </>
  );
}
