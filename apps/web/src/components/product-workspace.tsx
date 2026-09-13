import { useState, type ReactNode } from "react";

import { InfoCircleOutlined } from "@ant-design/icons";
import { Collapse, Tooltip } from "antd";

import { Badge } from "./ui";

export type WorkspaceMetric = {
  label: string;
  value: ReactNode;
  tone?: string;
  hint?: string;
  statusLabel?: ReactNode;
};

export type WorkspaceOverviewProps = {
  eyebrow: string;
  title: string;
  description?: string;
  metrics: WorkspaceMetric[];
  actions?: ReactNode;
  children?: ReactNode;
};

export function WorkspaceOverview({
  eyebrow,
  title,
  description,
  metrics,
  actions,
  children,
}: WorkspaceOverviewProps) {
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
            {metric.statusLabel && metric.tone ? <Badge tone={metric.tone}>{metric.statusLabel}</Badge> : null}
          </div>
        ))}
      </div>
      {children ? <div className="workspace-overview-extra">{children}</div> : null}
    </section>
  );
}

export function InfoHint({ text }: { text: string }) {
  return (
    <Tooltip title={text} placement="topRight" classNames={{ root: "product-info-tooltip" }}>
      <InfoCircleOutlined
        className="info-hint"
        role="img"
        tabIndex={0}
        aria-label={text}
        onClick={(event) => event.stopPropagation()}
      />
    </Tooltip>
  );
}

export function AdvancedSection({
  title,
  description,
  meta,
  defaultOpen = false,
  className = "span-12",
  bodyClassName = "",
  activeKey,
  onActiveKeyChange,
  children,
}: {
  title: ReactNode;
  description?: string;
  meta?: ReactNode;
  defaultOpen?: boolean;
  className?: string;
  bodyClassName?: string;
  activeKey?: string[];
  onActiveKeyChange?: (activeKey: string[]) => void;
  children: ReactNode;
}) {
  const extra = meta || description ? (
    <span className="advanced-product-extra">
      {meta ? <span className="advanced-product-meta">{meta}</span> : null}
      {description ? <InfoHint text={description} /> : null}
    </span>
  ) : null;
  const [internalActiveKey, setInternalActiveKey] = useState<string[]>(
    defaultOpen ? ["content"] : [],
  );
  const isControlled = activeKey !== undefined;
  const currentActiveKey = isControlled ? activeKey : internalActiveKey;

  return (
    <section className={`advanced-product-section ${className}`}>
      <Collapse
        className="advanced-product-collapse"
        bordered={false}
        // ``defaultOpen`` was previously only fed into local state that the
        // uncontrolled Collapse never received, so every caller asking for an
        // open-by-default section silently got a closed one.
        defaultActiveKey={defaultOpen ? ["content"] : []}
        activeKey={isControlled ? currentActiveKey : undefined}
        onChange={(keys) => {
          const next = Array.isArray(keys) ? keys.map(String) : [String(keys)];
          if (isControlled) {
            onActiveKeyChange?.(next);
          } else {
            setInternalActiveKey(next);
          }
        }}
        items={[
          {
            key: "content",
            label: <span className="advanced-product-title">{title}</span>,
            extra,
            children: (
              <div className={`advanced-product-body ${bodyClassName}`.trim()}>
                {children}
              </div>
            ),
          },
        ]}
      />
    </section>
  );
}
