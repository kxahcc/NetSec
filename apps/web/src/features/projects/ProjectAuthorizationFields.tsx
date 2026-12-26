import { Form, Input, Select } from "antd";

import { useI18n } from "../../i18n";

const { TextArea } = Input;

export function ProjectAuthorizationFields() {
  const { L } = useI18n();
  const riskOptions = ["safe_mode", "manual_review", "open_mode"].map((value) => ({
    value,
    label: L(`r3.risk.${value}`),
  }));
  return (
    <>
      <Form.Item
        name="risk_mode"
        label={L("r3.projects.fieldRiskMode")}
        extra={L("r3.projects.fieldRiskModeHint")}
      >
        <Select options={riskOptions} />
      </Form.Item>
      <Form.Item name="objectives" label={L("r3.projects.fieldObjectives")}>
        <TextArea rows={2} placeholder={L("r3.projects.fieldObjectivesPlaceholder")} maxLength={4000} />
      </Form.Item>
      <Form.Item name="roe_notes" label={L("r3.projects.fieldRoe")}>
        <TextArea rows={3} placeholder={L("r3.projects.fieldRoePlaceholder")} maxLength={4000} />
      </Form.Item>
    </>
  );
}
