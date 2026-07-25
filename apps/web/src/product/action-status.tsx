import { Alert, Button, Space, Spin, Typography } from "antd";
import type { ReactNode } from "react";

export type ActionStatusKind = "idle" | "running" | "success" | "error" | "blocked";

export function ActionStatusCard({
  status,
  title,
  description,
  next,
  actions,
}: {
  status: ActionStatusKind;
  title: string;
  description?: ReactNode;
  next?: ReactNode;
  actions?: ReactNode;
}) {
  if (status === "idle") {
    return null;
  }
  const alertType = status === "success" ? "success" : status === "error" ? "error" : status === "blocked" ? "warning" : "info";

  return (
    <Alert
      className="action-status-card"
      type={alertType}
      showIcon
      message={
        <Space>
          {status === "running" ? <Spin size="small" /> : null}
          <span>{title}</span>
        </Space>
      }
      description={
        <div>
          {description ? <Typography.Paragraph>{description}</Typography.Paragraph> : null}
          {next ? <Typography.Paragraph type="secondary">{next}</Typography.Paragraph> : null}
          {actions ? <div className="action-status-actions">{actions}</div> : null}
        </div>
      }
      action={actions && typeof actions === "string" ? <Button>{actions}</Button> : undefined}
    />
  );
}
