/**
 * The mapping view (C45, first phase).
 *
 * Stage 1's deliverable is not "the crawler ran": it is an asset inventory, a profile, a
 * risk grading and a **ranked target set** that the selection layer consumes.  This panel
 * renders exactly that from `GET /engagements/{id}/obligations`'s `recon` block -- the same
 * projection the disposal view reads, so the two phases cannot disagree about the surface.
 *
 * It also carries the two readings that say how much mapping this run owed (entry shape and
 * depth) and what came back from disposal (backfill).  An unrouted or unrated surface is
 * shown as such rather than smoothed over.
 */
import { useQuery } from "@tanstack/react-query";
import { Alert, Empty, Space, Table, Tag } from "antd";
import type { ColumnsType } from "antd/es/table";

import { api } from "../api";
import { useI18n } from "../i18n";
import { netsecQueryKeys } from "../product/query-keys";
import { entryShapeDepthLabel, entryShapeFactLabel, entryShapeLabel } from "../product/entry-shape";

type TargetRow = { unit: string; risk_level: string; rank: number };

export function ReconBoard({ engagementId }: { engagementId: string }) {
  const { L } = useI18n();
  const enabled = Boolean(engagementId);
  const { data, error, isLoading } = useQuery({
    queryKey: netsecQueryKeys.engagement.obligations(engagementId || "none"),
    queryFn: () => api.obligations(engagementId),
    enabled,
    refetchInterval: enabled ? 5000 : false,
  });

  if (!enabled) {
    return (
      <section className="recon-board" data-testid="recon-board">
        <div className="recon-board-head">
          <strong>{L("recon.title")}</strong>
          <span className="muted">{L("obligations.noEngagement")}</span>
        </div>
      </section>
    );
  }

  const recon = (data?.recon || {}) as Record<string, unknown>;
  const targetSet = (recon.target_set as TargetRow[]) || [];
  const columns: ColumnsType<TargetRow> = [
    { title: L("recon.column.unit"), dataIndex: "unit", key: "unit" },
    {
      title: L("recon.column.risk"),
      dataIndex: "risk_level",
      key: "risk_level",
      render: (value: string) => <Tag>{value}</Tag>,
    },
    { title: L("recon.column.rank"), dataIndex: "rank", key: "rank" },
  ];

  const number = (key: string): string =>
    recon[key] === undefined || recon[key] === null ? "-" : String(recon[key]);
  const listOf = (key: string): string[] => ((recon[key] as string[]) || []).slice();

  return (
    <section className="recon-board" data-testid="recon-board">
      <div className="recon-board-head">
        <Space direction="vertical" size={2}>
          <strong>{L("recon.title")}</strong>
          <span className="muted">{L("recon.hint")}</span>
        </Space>
      </div>
      {error ? (
        <Alert type="warning" showIcon message={L("recon.unavailable")} description={L("recon.unavailableDetail")} />
      ) : null}
      <div className="recon-board-summary">
        <span>{L("recon.entryShape")} <strong>{entryShapeLabel(number("entry_shape"), L)}</strong></span>
        <span>{L("recon.depth")} <strong>{entryShapeDepthLabel(number("mapping_depth"), L)}</strong></span>
        {/* "资产 0" used to sit next to a page header that said "2 资产": this number counts units
            of kind *asset* in the mapping ledger, not the project's assets.  The header owns the
            asset count; this row only states what the mapping enumerated. */}
        <span>{L("recon.endpoints")} <strong>{number("endpoint_discovered")}</strong></span>
        <span>{L("recon.inputs")} <strong>{number("input_discovered")}</strong></span>
        <span>{L("recon.fingerprints")} <strong>{number("fingerprint_count")}</strong></span>
        <span>
          {L("recon.rated")} <strong>{number("risk_rated_count")}</strong>
          {` / ${number("unit_count")}`}
        </span>
        <span>{L("recon.backfilled")} <strong>{number("backfilled_asset_count")}</strong></span>
      </div>
      {listOf("minimal_profile_missing").length ? (
        <Alert
          type="warning"
          showIcon
          message={L("recon.minimalProfileMissing")}
          description={listOf("minimal_profile_missing")
            .map((fact) => entryShapeFactLabel(fact, L))
            .join("、")}
        />
      ) : null}
      <Table<TargetRow>
        size="small"
        rowKey="unit"
        loading={isLoading}
        columns={columns}
        dataSource={targetSet}
        pagination={{ pageSize: 10, hideOnSinglePage: true }}
        locale={{ emptyText: <Empty description={L("recon.emptyTargetSet")} /> }}
      />
      {listOf("backfill_new_targets").length ? (
        <div className="muted">
          {L("recon.backfillTargets")} {listOf("backfill_new_targets").join(", ")}
        </div>
      ) : null}
    </section>
  );
}
