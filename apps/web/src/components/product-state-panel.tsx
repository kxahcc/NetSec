import {
  CheckCircleOutlined,
  CloseCircleOutlined,
  InfoCircleOutlined,
  WarningOutlined,
} from "@ant-design/icons";
import { Button, Skeleton } from "antd";
import type { ReactNode } from "react";

export function ProductLoadingPanel({ label }: { label: string }) {
  return (
    <section
      className="panel span-12 r3-state-panel g54p-loading-panel"
      aria-busy="true"
      aria-label={label}
    >
      <div className="g54p-loading-head">
        <span className="g54p-loading-pulse" aria-hidden />
        <strong>{label}</strong>
      </div>
      <Skeleton active paragraph={{ rows: 4 }} />
    </section>
  );
}

export function ProductMessagePanel({
  tone = "info",
  title,
  description,
  action,
}: {
  tone?: "info" | "success" | "warning" | "error";
  title: string;
  description?: string;
  action?: ReactNode;
}) {
  const icon = tone === "error"
    ? <CloseCircleOutlined />
    : tone === "warning"
      ? <WarningOutlined />
      : tone === "success"
        ? <CheckCircleOutlined />
        : <InfoCircleOutlined />;
  return (
    <section
      className={`panel span-12 r3-state-panel g54p-state-panel is-${tone}`}
      role={tone === "error" ? "alert" : "status"}
      aria-live={tone === "error" ? "assertive" : "polite"}
    >
      <span className="g54p-state-mark" aria-hidden>{icon}</span>
      <div className="g54p-state-copy">
        <strong>{title}</strong>
        {description ? <p>{description}</p> : null}
        {action ? <div className="g54p-state-action">{action}</div> : null}
      </div>
    </section>
  );
}

export function ProductRetryPanel({
  title,
  description,
  retryLabel,
  onRetry,
}: {
  title: string;
  description: string;
  retryLabel: string;
  onRetry: () => void;
}) {
  return (
    <ProductMessagePanel
      tone="error"
      title={title}
      description={description}
      action={<Button size="small" onClick={onRetry}>{retryLabel}</Button>}
    />
  );
}
