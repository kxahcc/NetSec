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
import { Alert, Badge, Button, Empty, Input, Space, Table, Tag, Tooltip } from "antd";
import type { ColumnsType } from "antd/es/table";

import { api } from "../api";
import { useI18n } from "../i18n";
import { netsecQueryKeys } from "../product/query-keys";
import { usePaging } from "../product/table-paging";
import { Panel } from "./ui";
import {
  OBLIGATION_ORIGIN_ORDER,
  OBLIGATION_STATUS_ORDER,
  classLabel,
  gapLabel,
  isGapCode,
  obligationOriginLabel,
  obligationStatusLabel,
  orderedTokens,
  unitKindLabel,
} from "../product/run-vocabulary";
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
  missionId = "",
  live = false,
  onOpenCockpit,
}: {
  engagementId: string;
  missionId?: string;
  live?: boolean;
  onOpenCockpit?: () => void;
}) {
  const { L } = useI18n();
  const [selected, setSelected] = useState<ObligationRow | null>(null);
  const [query, setQuery] = useState("");
  const paging = usePaging();
  const enabled = Boolean(engagementId);
  const { data, error, isLoading, refetch } = useQuery({
    queryKey: netsecQueryKeys.engagement.obligations(engagementId || "none", missionId),
    queryFn: () => api.obligations(engagementId, missionId),
    enabled,
    refetchInterval: enabled && live ? 5000 : false,
  });

  if (!enabled) {
    // No engagement selected: say so.  Rendering nothing would look like a page that has
    // no obligations, which is a different statement.
    return (
      <Panel title={L("obligations.title")} eyebrow={L("obligations.eyebrow")} span="span-12">
        <div className="obligation-board" data-testid="obligation-board">
          <span className="muted">{L("obligations.noEngagement")}</span>
        </div>
      </Panel>
    );
  }

  const summary = data?.summary || {};
  const total = Number(summary.obligation_total || 0);
  const open = Number(summary.open_obligation_count || 0);
  const terminalRate = Number(summary.obligation_terminal_rate || 0);
  const byStatus = (summary.terminal_by_status as Record<string, number>) || {};
  const byOrigin = (summary.by_origin as Record<string, number>) || {};
  const allRows = data?.obligations || [];
  // The summary reads as words, not as the ledger's own dictionary: `{"accepted":53}`
  // printed next to a count looks like a verdict the platform made, and it is the same
  // fact the header already states.
  const statusSummary = orderedTokens(byStatus, OBLIGATION_STATUS_ORDER);
  const originSummary = orderedTokens(byOrigin, OBLIGATION_ORIGIN_ORDER);
  // "Accepted" is two facts: a conclusion about a class, and a fact about the surface
  // (this endpoint exists, this input point was seen).  The header printed one number, and
  // on the first full acceptance run that number (75) was mostly mapping facts -- it read
  // as "75 vulnerabilities".  Both halves are printed now, and the raw accepted chip is
  // replaced by them.
  const acceptedConclusions = Number(summary.accepted_class_conclusion_count || 0);
  const acceptedFacts = Number(summary.accepted_surface_fact_count || 0);
  const acceptedTotal = acceptedConclusions + acceptedFacts;
  const statusChips = statusSummary.filter(([token]) => token !== "accepted");
  const needle = query.trim().toLowerCase();
  const rows = needle
    ? allRows.filter((row) =>
        [
          row.unit_id,
          row.unit_kind,
          row.name,
          row.class,
          classLabel(L, row.class),
          obligationStatusLabel(L, row.status),
          (row.missing || []).join(" "),
        ]
          .join(" ")
          .toLowerCase()
          .includes(needle),
      )
    : allRows;

  /** One filter control per column, built from the values this run actually has. */
  const filterOptions = (values: readonly string[], label: (value: string) => string) =>
    values.map((value) => ({ text: label(value), value }));
  const presentStatuses = [...new Set(allRows.map((row) => String(row.status || "")))].filter(Boolean);
  const presentOrigins = [...new Set(allRows.map((row) => String(row.origin || "")))].filter(Boolean);

  const columns: ColumnsType<ObligationRow> = [
    {
      title: L("obligations.column.unit"),
      dataIndex: "unit_id",
      key: "unit_id",
      render: (_value, row) => (
        <Space direction="vertical" size={0} className="obligation-unit-cell">
          {/* A long URL used to widen the span past its cell (measured: 316px of content in a
              218px cell, overflow visible) and the tail landed in the neighbouring column, so a
              row read "端点存在 ss_r".  Clipped with an ellipsis, full value on hover. */}
          <Tooltip title={row.unit_id || undefined}>
            <span className="obligation-unit-value">{row.unit_id || "-"}</span>
          </Tooltip>
          <span className="muted">
            {unitKindLabel(L, row.unit_kind)}
            {row.name ? ` · ${row.name}` : ""}
          </span>
        </Space>
      ),
    },
    {
      title: L("obligations.column.class"),
      dataIndex: "class",
      key: "class",
      filters: filterOptions(
        [...new Set(allRows.map((row) => String(row.class || "")))].filter(Boolean),
        (value) => classLabel(L, value),
      ),
      onFilter: (value, row) => String(row.class || "") === String(value),
      render: (value: string) => <Tag>{classLabel(L, value)}</Tag>,
    },
    {
      title: L("obligations.column.status"),
      dataIndex: "status",
      key: "status",
      filters: filterOptions(presentStatuses, (value) => obligationStatusLabel(L, value)),
      onFilter: (value, row) => String(row.status || "") === String(value),
      render: (value: string, row) => (
        <Badge
          status={statusTone(value, row.terminal) === "success" ? "success" : "warning"}
          text={`${obligationStatusLabel(L, value)}${isOpen(row) ? ` · ${L("obligations.open")}` : ""}`}
        />
      ),
    },
    {
      title: L("obligations.column.origin"),
      dataIndex: "origin",
      key: "origin",
      filters: filterOptions(presentOrigins, (value) => obligationOriginLabel(L, value)),
      onFilter: (value, row) => String(row.origin || "") === String(value),
      render: (value: string) => <Tag>{obligationOriginLabel(L, value)}</Tag>,
    },
    {
      title: L("obligations.column.gap"),
      dataIndex: "missing",
      key: "missing",
      render: (value: string[]) => {
        if (!value || !value.length) return <span className="muted">-</span>;
        const [first, ...rest] = value;
        // The ledger's own codes get a phrase; the model's own sentence is shown as the
        // model's sentence, labelled, with the whole list behind the tooltip.  Showing an
        // English sentence in the same slot as a code made the column unreadable and made
        // the two kinds of gap look like one.
        const fromModel = !isGapCode(first);
        const head = fromModel
          ? `${L("obligations.gap.modelStated")}: ${first}`
          : gapLabel(L, first);
        const full = value.join(" · ");
        return (
          <Space direction="vertical" size={0}>
            <Tooltip title={full}>
              <span className="obligation-gap-line">{head}</span>
            </Tooltip>
            {rest.length ? (
              <Tooltip title={full}>
                <span className="muted">{L("obligations.gap.more", { count: rest.length })}</span>
              </Tooltip>
            ) : null}
          </Space>
        );
      },
    },
    {
      title: L("obligations.column.evidence"),
      dataIndex: "evidence_ref_count",
      key: "evidence_ref_count",
      sorter: (a, b) => Number(a.evidence_ref_count || 0) - Number(b.evidence_ref_count || 0),
      width: 116,
      align: "right",
    },
    {
      title: "",
      key: "detail",
      fixed: "right",
      width: 88,
      render: (_value, row) => (
        <Button size="small" onClick={() => setSelected(row)}>
          {L("obligations.detail.open")}
        </Button>
      ),
    },
  ];

  return (
    <Panel title={L("obligations.title")} eyebrow={L("obligations.eyebrow")} span="span-12">
      <div className="obligation-board" data-testid="obligation-board">
      <div className="obligation-board-head">
        <span className="muted">{L("obligations.hint")}</span>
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
        <span className="muted obligation-board-breakdown">
          {L("obligations.summary.byStatus")}
          {acceptedTotal ? (
            <>
              <Tag key="status-accepted-conclusions">
                {`${L("obligations.summary.acceptedConclusions")} ${acceptedConclusions}`}
              </Tag>
              <Tag key="status-accepted-facts">
                {`${L("obligations.summary.acceptedFacts")} ${acceptedFacts}`}
              </Tag>
            </>
          ) : null}
          {statusChips.length
            ? statusChips.map(([token, count]) => (
                <Tag key={`status-${token}`}>{`${obligationStatusLabel(L, token)} ${count}`}</Tag>
              ))
            : acceptedTotal
              ? null
              : " -"}
        </span>
        <span className="muted obligation-board-breakdown">
          {L("obligations.summary.byOrigin")}
          {originSummary.length
            ? originSummary.map(([token, count]) => (
                <Tag key={`origin-${token}`}>{`${obligationOriginLabel(L, token)} ${count}`}</Tag>
              ))
            : " -"}
        </span>
      </div>
      <div className="obligation-board-toolbar">
        <Input.Search
          allowClear
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder={L("obligations.filter.search")}
        />
      </div>
      <Table<ObligationRow>
        size="small"
        rowKey="obligation_id"
        loading={isLoading}
        columns={columns}
        dataSource={rows}
        // The table is wider than a laptop viewport once the gap text is in it: without a
        // scroll container the last two columns (Evidence, the detail button) fell off the
        // right edge with no way to reach them.
        scroll={{ x: 1080 }}
        pagination={paging.pagination}
        locale={{ emptyText: <Empty description={L("obligations.empty")} /> }}
      />
      {selected ? (
        <div className="obligation-detail" data-testid="obligation-detail">
          <div className="obligation-board-head">
            <Space direction="vertical" size={2}>
              <strong>{`${selected.unit_id} × ${classLabel(L, selected.class)}`}</strong>
              <span className="muted">
                {`${L("obligations.detail.technicalId")}: ${selected.obligation_id}`}
              </span>
            </Space>
            <Button size="small" onClick={() => setSelected(null)}>
              {L("obligations.detail.close")}
            </Button>
          </div>
          <dl>
            <dt>{L("obligations.detail.status")}</dt>
            <dd>{obligationStatusLabel(L, selected.status)}</dd>
            <dt>{L("obligations.detail.origin")}</dt>
            <dd>{selected.origin ? obligationOriginLabel(L, selected.origin) : "-"}</dd>
            <dt>{L("obligations.detail.createdFrom")}</dt>
            <dd>{selected.created_from || "-"}</dd>
            <dt>{L("obligations.detail.gap")}</dt>
            <dd>{selected.missing?.length ? selected.missing.map((gap) => gapLabel(L, gap)).join("、") : "-"}</dd>
          <dt>{L("obligations.detail.reason")}</dt>
          {/* A platform-written reason is a code (the console words it); the model's own
              reason is a sentence and is shown as written. */}
          <dd>{selected.reason ? (isGapCode(selected.reason) ? gapLabel(L, selected.reason) : selected.reason) : "-"}</dd>
            <dt>{L("obligations.detail.evidence")}</dt>
            <dd>{selected.evidence_refs?.length ? selected.evidence_refs.join(", ") : "-"}</dd>
          </dl>
        </div>
      ) : null}
      </div>
    </Panel>
  );
}
