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
  description: string;
  metrics: WorkspaceMetric[];
  actions?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <section className="panel span-12 workspace-overview">
      <div className="workspace-overview-main">
        <div>
          <p className="eyebrow">{eyebrow}</p>
          <h2>{title}</h2>
          <p>{description}</p>
        </div>
        {actions ? <div className="workspace-overview-actions">{actions}</div> : null}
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
