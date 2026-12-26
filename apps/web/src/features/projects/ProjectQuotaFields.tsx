import { Form, InputNumber, Switch, Typography } from "antd";

import { useI18n } from "../../i18n";

const { Text } = Typography;

export function ProjectQuotaFields() {
  const { L } = useI18n();
  return (
    <>
      <div className="r3-quota-grid">
        {(["passive_candidates", "dns_verification", "http_probe", "port_scan", "deep_test_targets"] as const)
          .map((key) => (
            <Form.Item key={key} name={["quotas", key]} label={L(`r3.projects.quota.${key}`)}>
              <InputNumber min={0} precision={0} style={{ width: "100%" }} />
            </Form.Item>
          ))}
      </div>
      <Form.Item
        name={["quotas", "auto_approve_candidates"]}
        label={L("r3.projects.quotaAutoApprove")}
        extra={L("r3.projects.quotaAutoApproveHint")}
        valuePropName="checked"
      >
        <Switch aria-label={L("r3.projects.quotaAutoApprove")} />
      </Form.Item>
      <Text type="secondary">{L("r3.projects.quotaSummaryHint")}</Text>
    </>
  );
}
