import type { ReactNode } from "react";

import { Badge } from "./ui";

export type WorkspaceMetric = {
  label: string;
  value: ReactNode;
  tone?: string;
  hint?: string;
};

export function WorkspaceOverview({
  eyebrow,
  title,
  description,
  metrics,
  actions,
  children,
}: {
  eyebrow: string;
  title: string;
  description?: string;
  metrics: WorkspaceMetric[];
  actions?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <section className="panel span-12 workspace-overview">
      <div className="workspace-overview-main">
        <div className="workspace-overview-title">
          <p className="eyebrow">{eyebrow}</p>
          <h2>{title}</h2>
        </div>
        <div className="workspace-overview-toolbar">
          {description ? <InfoHint text={description} /> : null}
          {actions ? <div className="workspace-overview-actions">{actions}</div> : null}
        </div>
      </div>
      <div className="workspace-overview-metrics">
        {metrics.map((metric) => (
          <div className="overview-metric" key={metric.label}>
            <div>
              <strong>{metric.value}</strong>
              <span>{metric.label}</span>
            </div>
            {metric.hint ? <small>{metric.hint}</small> : null}
            {metric.tone ? <Badge tone={metric.tone}>{metric.tone}</Badge> : null}
          </div>
        ))}
      </div>
      {children ? <div className="workspace-overview-extra">{children}</div> : null}
    </section>
  );
}

export function InfoHint({ text }: { text: string }) {
  return (
    <span className="info-hint" tabIndex={0} aria-label={text} data-tooltip={text}>
      i
    </span>
  );
}

export function AdvancedSection({
  title,
  description,
  defaultOpen = false,
  className = "span-12",
  children,
}: {
  title: string;
  description?: string;
  defaultOpen?: boolean;
  className?: string;
  children: ReactNode;
}) {
  return (
    <details className={`advanced-product-section ${className}`} open={defaultOpen}>
      <summary>
        <span>{title}</span>
        {description ? <InfoHint text={description} /> : null}
      </summary>
      <div className="advanced-product-body">{children}</div>
    </details>
  );
}
