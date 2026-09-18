/**
 * The disposal view (C26/C52).
 *
 * The console used to show the run as a pipeline: stage progress, node flow, channel
 * lists, work orders.  None of that is what the run is actually doing -- the run works
 * *obligations* (one unit x one class), and each one is either terminal with evidence or
 * open with a named gap.  This panel renders exactly that, and nothing else: the summary
 * counts, one row per obligation, and the detail of the selected row (where it came from,
 * what it is missing, which evidence it already has).
 *
 * Every value comes from `GET /engagements/{id}/obligations`, which is the server's
 * projection of the recorded ledger.  The page keeps no second notion of run state, and
 * an unreadable projection says so instead of rendering an empty table.
 */
import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Alert, Badge, Button, Empty, Space, Table, Tag } from "antd";
import type { ColumnsType } from "antd/es/table";

import { api } from "../api";
import { useI18n } from "../i18n";
import { netsecQueryKeys } from "../product/query-keys";
import type { ObligationRow } from "../types";

/**
 * Whether an obligation is still on the table, decided by the ledger's own `terminal`
 * flag rather than by a hand-listed set of statuses.
 *
 * `inconclusive` and `not_attempted` are terminal states -- a terminal state always
 * carries the reason it ended that way -- so listing them as "open" made every such row
 * read `inconclusive · open` while the same panel's header read `Open 0` and
 * `Terminal rate 100%`.  A reader cannot tell which of the two the panel believes, and the
 * one that is wrong is the row.  (Found in a real browser on the 2026-09-18 closure run.)
 */
function isOpen(row: Pick<ObligationRow, "terminal">): boolean {
  return !row.terminal;
}

function statusTone(status: string, terminal: boolean): "success" | "warning" | "error" | "default" {
  if (status === "accepted") {
    return "success";
  }
  if (status === "refuted") {
    return "error";
  }
  if (terminal) {
    return "default";
  }
  return "warning";
}

export function ObligationBoard({
  engagementId,
  onOpenCockpit,
}: {
  engagementId: string;
  onOpenCockpit?: () => void;
}) {
  const { L } = useI18n();
  const [selected, setSelected] = useState<ObligationRow | null>(null);
  const enabled = Boolean(engagementId);
  const { data, error, isLoading, refetch } = useQuery({
    queryKey: netsecQueryKeys.engagement.obligations(engagementId || "none"),
    queryFn: () => api.obligations(engagementId),
    enabled,
    refetchInterval: enabled ? 5000 : false,
  });

  if (!enabled) {
    // No engagement selected: say so.  Rendering nothing would look like a page that has
    // no obligations, which is a different statement.
    return (
      <section className="obligation-board" data-testid="obligation-board">
        <div className="obligation-board-head">
          <Space direction="vertical" size={2}>
            <strong>{L("obligations.title")}</strong>
            <span className="muted">{L("obligations.noEngagement")}</span>
          </Space>
        </div>
      </section>
    );
  }

  const summary = data?.summary || {};
  const total = Number(summary.obligation_total || 0);
  const open = Number(summary.open_obligation_count || 0);
  const terminalRate = Number(summary.obligation_terminal_rate || 0);
  const byStatus = (summary.terminal_by_status as Record<string, number>) || {};
  const byOrigin = (summary.by_origin as Record<string, number>) || {};
  const rows = data?.obligations || [];

  const columns: ColumnsType<ObligationRow> = [
    {
      title: L("obligations.column.unit"),
      dataIndex: "unit_id",
      key: "unit_id",
      render: (_value, row) => (
        <Space direction="vertical" size={0}>
          <span>{row.unit_id || "-"}</span>
          <span className="muted">
            {row.unit_kind}
            {row.name ? ` · ${row.name}` : ""}
          </span>
        </Space>
      ),
    },
    {
      title: L("obligations.column.class"),
      dataIndex: "class",
      key: "class",
      render: (value: string) => <Tag>{value || L("obligations.unclassified")}</Tag>,
    },
    {
      title: L("obligations.column.status"),
      dataIndex: "status",
      key: "status",
      render: (value: string, row) => (
        <Badge
          status={statusTone(value, row.terminal) === "success" ? "success" : "warning"}
          text={`${value || "-"}${isOpen(row) ? ` · ${L("obligations.open")}` : ""}`}
        />
      ),
    },
    {
      title: L("obligations.column.origin"),
      dataIndex: "origin",
      key: "origin",
      render: (value: string) => <Tag>{value || "-"}</Tag>,
    },
    {
      title: L("obligations.column.gap"),
      dataIndex: "missing",
      key: "missing",
      render: (value: string[]) =>
        value && value.length ? value.join(", ") : <span className="muted">-</span>,
    },
    {
      title: L("obligations.column.evidence"),
      dataIndex: "evidence_ref_count",
      key: "evidence_ref_count",
    },
    {
      title: "",
      key: "detail",
      render: (_value, row) => (
        <Button size="small" onClick={() => setSelected(row)}>
          {L("obligations.detail.open")}
        </Button>
      ),
    },
  ];

  return (
    <section className="obligation-board" data-testid="obligation-board">
      <div className="obligation-board-head">
        <Space direction="vertical" size={2}>
          <strong>{L("obligations.title")}</strong>
          <span className="muted">{L("obligations.hint")}</span>
        </Space>
        <Space wrap>
          {onOpenCockpit ? <Button onClick={onOpenCockpit}>{L("obligations.openCockpit")}</Button> : null}
          <Button onClick={() => void refetch()}>{L("obligations.refresh")}</Button>
        </Space>
      </div>
      {error ? (
        <Alert
          type="warning"
          showIcon
          message={L("obligations.unavailable")}
          description={L("obligations.unavailableDetail")}
        />
      ) : null}
      <div className="obligation-board-summary">
        <span>
          {L("obligations.summary.total")} <strong>{total}</strong>
        </span>
        <span>
          {L("obligations.summary.open")} <strong>{open}</strong>
        </span>
        <span>
          {L("obligations.summary.terminalRate")}{" "}
          <strong>{`${Math.round(terminalRate * 100)}%`}</strong>
        </span>
        <span className="muted">
          {L("obligations.summary.byStatus")} {Object.keys(byStatus).length ? JSON.stringify(byStatus) : "-"}
        </span>
        <span className="muted">
          {L("obligations.summary.byOrigin")} {Object.keys(byOrigin).length ? JSON.stringify(byOrigin) : "-"}
        </span>
      </div>
      <Table<ObligationRow>
        size="small"
        rowKey="obligation_id"
        loading={isLoading}
        columns={columns}
        dataSource={rows}
        pagination={{ pageSize: 20, hideOnSinglePage: true }}
        locale={{ emptyText: <Empty description={L("obligations.empty")} /> }}
      />
      {selected ? (
        <div className="obligation-detail" data-testid="obligation-detail">
          <div className="obligation-board-head">
            <Space direction="vertical" size={2}>
              <strong>{`${selected.unit_id} × ${selected.class}`}</strong>
              <span className="muted">{selected.obligation_id}</span>
            </Space>
            <Button size="small" onClick={() => setSelected(null)}>
              {L("obligations.detail.close")}
            </Button>
          </div>
          <dl>
            <dt>{L("obligations.detail.status")}</dt>
            <dd>{selected.status}</dd>
            <dt>{L("obligations.detail.origin")}</dt>
            <dd>{selected.origin || "-"}</dd>
            <dt>{L("obligations.detail.createdFrom")}</dt>
            <dd>{selected.created_from || "-"}</dd>
            <dt>{L("obligations.detail.gap")}</dt>
            <dd>{selected.missing?.length ? selected.missing.join(", ") : "-"}</dd>
            <dt>{L("obligations.detail.reason")}</dt>
            <dd>{selected.reason || "-"}</dd>
            <dt>{L("obligations.detail.evidence")}</dt>
            <dd>{selected.evidence_refs?.length ? selected.evidence_refs.join(", ") : "-"}</dd>
          </dl>
        </div>
      ) : null}
    </section>
  );
}
