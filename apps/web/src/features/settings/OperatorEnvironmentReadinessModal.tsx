import { SafetyCertificateOutlined } from "@ant-design/icons";
import { Alert, Button, Divider, Modal, Space, Tag, Typography } from "antd";

import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import { formatTimestamp } from "../../product/time-format";
import type {
  OperatorEnvironmentProfile,
  OperatorEnvironmentReadinessResponse,
} from "../../types";

const { Text } = Typography;

function readinessColor(status: string): string {
  if (status === "ready" || status === "available") return "success";
  if (status === "unverified") return "processing";
  if (status === "degraded") return "warning";
  if (status === "disabled") return "default";
  return "error";
}

export function OperatorEnvironmentReadinessModal({
  profile,
  readiness,
  loading,
  refreshing,
  failed,
  error,
  onClose,
  onRecheck,
}: {
  profile: OperatorEnvironmentProfile | null;
  readiness: OperatorEnvironmentReadinessResponse | undefined;
  loading: boolean;
  refreshing: boolean;
  failed: boolean;
  error: unknown;
  onClose: () => void;
  onRecheck: () => void;
}) {
  const { L } = useI18n();
  const checkLabel = (checkId: string): string => {
    if (checkId === "process_runner") return L("operatorTools.env.readiness.check.process_runner");
    if (checkId === "browser_runtime") return L("operatorTools.env.readiness.check.browser_runtime");
    if (checkId === "remote_python_worker") return L("operatorTools.env.readiness.check.remote_python_worker");
    return checkId;
  };
  return (
    <Modal
      open={Boolean(profile)}
      width={760}
      destroyOnHidden
      title={profile
        ? `${L("operatorTools.env.readiness.title")} · ${profile.title || profile.profile_id}`
        : L("operatorTools.env.readiness.title")}
      onCancel={onClose}
      footer={[
        <Button key="close" onClick={onClose}>{L("operatorTools.common.close")}</Button>,
        <Button
          key="recheck"
          type="primary"
          icon={<SafetyCertificateOutlined />}
          loading={refreshing}
          onClick={onRecheck}
        >
          {L("operatorTools.common.recheck")}
        </Button>,
      ]}
    >
      {failed ? (
        <Alert
          type="error"
          showIcon
          title={L("operatorTools.env.readiness.failed")}
          description={userFacingErrorMessage(error, L)}
        />
      ) : loading ? (
        <Alert type="info" showIcon title={L("operatorTools.env.readiness.loading")} />
      ) : readiness ? (
        <Space orientation="vertical" size={12} style={{ width: "100%" }}>
          <Space wrap>
            <Tag color={readinessColor(readiness.status)}>
              {L(`operatorTools.env.readiness.status.${readiness.status}`)}
            </Tag>
            <Tag>{L("operatorTools.env.readiness.availableCount", { count: readiness.capability_counts.available || 0 })}</Tag>
            <Tag color="processing">{L("operatorTools.env.readiness.unverifiedCount", { count: readiness.capability_counts.unverified || 0 })}</Tag>
            <Tag color={(readiness.capability_counts.unavailable || 0) > 0 ? "error" : "default"}>
              {L("operatorTools.env.readiness.unavailableCount", { count: readiness.capability_counts.unavailable || 0 })}
            </Tag>
          </Space>
          <Text type="secondary">{L("operatorTools.env.readiness.probeHint")}</Text>
          <Text type="secondary">{L("operatorTools.env.readiness.checkedAt", { time: formatTimestamp(readiness.checked_at) })}</Text>
          <Divider style={{ margin: "4px 0" }}>{L("operatorTools.env.readiness.runtimeChecks")}</Divider>
          {readiness.checks.map((check) => (
            <div key={check.check_id} style={{ padding: "10px 12px", border: "1px solid var(--ant-color-border-secondary)", borderRadius: 8 }}>
              <Space wrap>
                <Tag color={readinessColor(check.status)}>{L(`operatorTools.env.readiness.checkStatus.${check.status}`)}</Tag>
                <Text strong>{checkLabel(check.check_id)}</Text>
                <Text type="secondary" code>{check.provider}</Text>
              </Space>
              <div style={{ marginTop: 6 }}>{check.detail}</div>
              {check.repair_hint ? <Text type="warning">{L("operatorTools.env.readiness.repair", { hint: check.repair_hint })}</Text> : null}
            </div>
          ))}
          <Divider style={{ margin: "4px 0" }}>{L("operatorTools.env.readiness.capabilityIssues")}</Divider>
          {readiness.capability_issues.length ? (
            <div style={{ maxHeight: 260, overflowY: "auto" }}>
              {readiness.capability_issues.map((issue) => (
                <div key={`${issue.capability_id}:${issue.status}`} style={{ padding: "6px 0", borderBottom: "1px solid var(--ant-color-border-secondary)" }}>
                  <Space wrap>
                    <Tag color={readinessColor(issue.status)}>{L(`operatorTools.env.readiness.checkStatus.${issue.status}`)}</Tag>
                    <Text code>{issue.capability_id}</Text>
                    {issue.provider ? <Text type="secondary">{issue.provider}</Text> : null}
                  </Space>
                  {issue.reason ? <div>{issue.reason}</div> : null}
                </div>
              ))}
            </div>
          ) : (
            <Alert type="success" showIcon title={L("operatorTools.env.readiness.noCapabilityIssues")} />
          )}
        </Space>
      ) : null}
    </Modal>
  );
}
