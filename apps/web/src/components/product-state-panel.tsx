import { Alert, Button, Skeleton } from "antd";
import type { ReactNode } from "react";

export function ProductLoadingPanel({ label }: { label: string }) {
  return (
    <section className="panel span-12 r3-state-panel" aria-busy="true" aria-label={label}>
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
  return (
    <section className="panel span-12 r3-state-panel">
      <Alert
        type={tone}
        showIcon
        message={title}
        description={description}
        action={action}
      />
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
