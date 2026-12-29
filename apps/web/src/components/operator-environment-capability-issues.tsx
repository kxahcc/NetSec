import { WarningOutlined } from "@ant-design/icons";
import { Pagination, Space, Tag, Typography } from "antd";
import { useEffect, useMemo, useState } from "react";

import { useI18n } from "../i18n";
import type { OperatorEnvironmentCapabilityIssue } from "../types/operator-tools";
import { runtimeV3CapabilityLabel } from "./runtime-v3-format";

const { Text } = Typography;

const DEFAULT_PAGE_SIZE = 4;

function statusColor(status: OperatorEnvironmentCapabilityIssue["status"]): string {
  return status === "unavailable" ? "error" : "warning";
}

function splitNames(value: string): string {
  return value
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean)
    .join(" · ");
}

function localizedReason(
  L: (key: string, values?: Record<string, string | number>) => string,
  reason: string,
): string {
  const binary = /^required binary is not installed:\s*(.+)$/i.exec(reason);
  if (binary) {
    return L("operatorTools.env.readiness.reason.missingBinary", {
      names: splitNames(binary[1]),
    });
  }
  const module = /^required Python module is not installed:\s*(.+)$/i.exec(reason);
  if (module) {
    return L("operatorTools.env.readiness.reason.missingPythonModule", {
      names: splitNames(module[1]),
    });
  }
  const providers = /^some provider binaries are not installed:\s*(.+)$/i.exec(reason);
  if (providers) {
    return L("operatorTools.env.readiness.reason.missingProviderBinaries", {
      names: splitNames(providers[1]),
    });
  }
  return reason || L("operatorTools.env.readiness.reason.notReported");
}

export function OperatorEnvironmentCapabilityIssues({
  issues,
  title,
  pageSize = DEFAULT_PAGE_SIZE,
  className = "",
}: {
  issues: OperatorEnvironmentCapabilityIssue[];
  title?: string;
  pageSize?: number;
  className?: string;
}) {
  const { L } = useI18n();
  const [page, setPage] = useState(1);
  const signature = useMemo(
    () => issues.map((issue) => `${issue.capability_id}:${issue.status}:${issue.provider}`).join("|"),
    [issues],
  );
  const effectivePageSize = Math.max(1, pageSize);
  const pageCount = Math.max(1, Math.ceil(issues.length / effectivePageSize));
  const currentPage = Math.min(page, pageCount);
  const start = (currentPage - 1) * effectivePageSize;
  const visible = issues.slice(start, start + effectivePageSize);
  const unavailable = issues.filter((issue) => issue.status === "unavailable").length;
  const unverified = issues.filter((issue) => issue.status === "unverified").length;

  useEffect(() => {
    setPage(1);
  }, [signature]);

  useEffect(() => {
    if (page > pageCount) setPage(pageCount);
  }, [page, pageCount]);

  if (!issues.length) return null;

  return (
    <section
      className={`operator-capability-issues ${className}`.trim()}
      aria-label={title || L("operatorTools.env.readiness.capabilityIssues")}
    >
      <div className="operator-capability-issues-head">
        <Space size={8} align="start">
          <WarningOutlined className="operator-capability-issues-icon" />
          <strong>{title || L("operatorTools.env.readiness.capabilityIssues")}</strong>
        </Space>
        <Space size={6} wrap>
          {unavailable ? (
            <Tag color="error">
              {L("operatorTools.env.readiness.checkStatus.unavailable")} · {unavailable}
            </Tag>
          ) : null}
          {unverified ? (
            <Tag color="warning">
              {L("operatorTools.env.readiness.checkStatus.unverified")} · {unverified}
            </Tag>
          ) : null}
        </Space>
      </div>
      <div className="operator-capability-issue-list">
        {visible.map((issue, index) => (
          <article
            className="operator-capability-issue-row"
            key={`${issue.capability_id}:${issue.status}:${issue.provider}:${start + index}`}
          >
            <div className="operator-capability-issue-top">
              <Tag color={statusColor(issue.status)}>
                {L(`operatorTools.env.readiness.checkStatus.${issue.status}`)}
              </Tag>
              <strong>{runtimeV3CapabilityLabel(L, issue.capability_id)}</strong>
              {issue.provider ? (
                <span className="operator-capability-issue-provider">{issue.provider}</span>
              ) : null}
            </div>
            <Text type="secondary" className="operator-capability-issue-reason">
              {localizedReason(L, issue.reason)}
            </Text>
          </article>
        ))}
      </div>
      {issues.length > effectivePageSize ? (
        <nav
          className="operator-capability-issues-pager"
          aria-label={L("operatorTools.env.readiness.capabilityIssuesPager")}
        >
          <Text type="secondary">
            {L("operatorTools.env.readiness.capabilityIssuesRange", {
              from: start + 1,
              to: Math.min(start + effectivePageSize, issues.length),
              total: issues.length,
            })}
          </Text>
          <Pagination
            current={currentPage}
            pageSize={effectivePageSize}
            total={issues.length}
            showSizeChanger={false}
            size="small"
            onChange={setPage}
          />
        </nav>
      ) : null}
    </section>
  );
}
