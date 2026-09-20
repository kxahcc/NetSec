/**
 * What backs the conclusions: evidence packages and the artifacts inside them.
 *
 * This is the answer to "凭什么这么判" on the deep-test page.  It shows the evidence
 * packages a run produced (what was snapshotted, how many checkpoints and artifacts came
 * with it) and the artifacts themselves with a search box and paging.
 *
 * It is a *reading*, not the stage-progress projection the page used to carry: the run's
 * obligations are the story now, and this panel only answers what was recorded.  Internal
 * ids stay behind a tooltip or in a `<code>` cell, the way the console has always done it.
 */
import { useState } from "react";
import { Button, Empty, Input, Space, Table, Tag, Tooltip } from "antd";
import type { ColumnsType } from "antd/es/table";

import { useI18n } from "../i18n";
import { AdvancedSection } from "./product-workspace";
import { compact } from "../ui-format";
import { usePaging } from "../product/table-paging";
import { artifactKindLabel } from "../product/artifact-kinds";
import { producerLabel } from "../product/evidence-producers";
import { formatTimestamp } from "../product/time-format";
import { hostPhaseLabel } from "./host-run-readings";
import { Panel } from "./ui";
import type { HostEvidenceArtifactSummary, HostRunEvidenceSyncRecord, HostRunRecord } from "../types";

export interface HostRunEvidencePanelProps {
  selectedHostRun: HostRunRecord | null;
  artifacts: HostEvidenceArtifactSummary[];
  artifactCounts: Record<string, number>;
  hostEvidenceSyncs: HostRunEvidenceSyncRecord[];
  selectedSyncId: string;
  setSelectedSyncId: (value: string) => void;
  selectedSyncDetail: { sync: HostRunEvidenceSyncRecord; events?: unknown[] } | null;
  syncHostRunEvidence: (runId?: string) => Promise<unknown>;
  runAction: (action: () => Promise<unknown> | unknown, failureLabel: string) => Promise<void>;
}

export function HostRunEvidencePanel({
  selectedHostRun,
  artifacts,
  artifactCounts,
  hostEvidenceSyncs,
  selectedSyncId,
  setSelectedSyncId,
  selectedSyncDetail,
  syncHostRunEvidence,
  runAction,
}: HostRunEvidencePanelProps) {
  const { L } = useI18n();
  const [artifactQuery, setArtifactQuery] = useState("");
  const packagePaging = usePaging(10);
  const artifactPaging = usePaging();

  const needle = artifactQuery.trim().toLowerCase();
  const rows = (needle
    ? artifacts.filter((item) =>
        [item.kind, item.tool_id, item.artifact_uri, item.evidence_type]
          .join(" ")
          .toLowerCase()
          .includes(needle),
      )
    : artifacts
  ).map((item, index) => ({ ...item, rowKey: `${item.artifact_uri}:${item.sequence}:${index}` }));

  const artifactColumns: ColumnsType<(typeof rows)[number]> = [
    {
      title: L("hostEvidence.column.kind"),
      dataIndex: "kind",
      key: "kind",
      width: 140,
      render: (value: string) => <Tag>{artifactKindLabel(value, L)}</Tag>,
    },
    {
      title: L("hostEvidence.column.tool"),
      dataIndex: "tool_id",
      key: "tool_id",
      width: 160,
      render: (value: string) => producerLabel(value, L) || "-",
    },
    {
      title: L("hostEvidence.column.artifact"),
      dataIndex: "artifact_uri",
      key: "artifact_uri",
      render: (value: string) => (
        <Tooltip title={value}>
          <code>{compact(String(value || ""), 72)}</code>
        </Tooltip>
      ),
    },
    {
      title: L("hostEvidence.column.observedAt"),
      dataIndex: "observed_at",
      key: "observed_at",
      width: 180,
      // The raw payload carries an ISO instant; a console cell renders the console's one
      // timestamp form, the same way the checkpoint trail does.
      render: (value: string) => formatTimestamp(value),
    },
  ];

  const syncColumns: ColumnsType<HostRunEvidenceSyncRecord> = [
    {
      title: L("hostEvidence.column.syncedAt"),
      dataIndex: "synced_at",
      key: "synced_at",
      width: 190,
      render: (value: string) => formatTimestamp(value),
    },
    {
      title: L("hostEvidence.column.checkpoints"),
      dataIndex: "checkpoint_count",
      key: "checkpoint_count",
      width: 110,
    },
    {
      title: L("hostEvidence.column.artifacts"),
      dataIndex: "artifact_count",
      key: "artifact_count",
      width: 110,
    },
    {
      title: L("hostEvidence.column.evidenceRefs"),
      dataIndex: "evidence_ref_count",
      key: "evidence_ref_count",
      width: 110,
    },
    {
      title: L("hostEvidence.column.recap"),
      dataIndex: "latest_recap_headline",
      key: "latest_recap_headline",
      // The field holds the run's latest graph node id.  Printing it as-is put a token
      // ("host_report_recovery") in a column headed "latest recap"; the node ids the
      // platform declares have names, and this is where they are looked up.
      render: (value: string, row) => {
        const headline = String(value || "").trim();
        const text = headline
          ? hostPhaseLabel(headline, L)
          : String(row.snapshot_reason || "").trim() || "-";
        return (
          <Tooltip title={row.snapshot_ok ? "" : row.snapshot_reason}>
            <span>{compact(text, 80)}</span>
          </Tooltip>
        );
      },
    },
    {
      title: "",
      key: "open",
      width: 96,
      render: (_value, row) => (
        <Button size="small" onClick={() => setSelectedSyncId(row.sync_id)}>
          {L("hostEvidence.open")}
        </Button>
      ),
    },
  ];

  const kinds = Object.entries(artifactCounts || {}).filter(([, count]) => Number(count) > 0);

  return (
    <Panel
      title={L("hostEvidence.title")}
      eyebrow={L("hostEvidence.eyebrow")}
      span="span-12"
      id="host-run-evidence"
    >
      <p className="muted">{L("hostEvidence.hint")}</p>
      <div className="host-evidence-summary">
        <span>
          {L("hostEvidence.summary.packages")} <strong>{hostEvidenceSyncs.length}</strong>
        </span>
        <span>
          {L("hostEvidence.summary.artifacts")} <strong>{artifacts.length}</strong>
        </span>
        {kinds.length ? (
          <span className="muted host-evidence-kinds">
            {kinds.map(([kind, count]) => (
              <Tag key={kind}>{`${artifactKindLabel(kind, L)} ${count}`}</Tag>
            ))}
          </span>
        ) : null}
        <Button
          size="small"
          disabled={!selectedHostRun}
          onClick={() =>
            void runAction(
              () => syncHostRunEvidence(selectedHostRun?.run_id),
              L("hostEvidence.syncFailed"),
            )
          }
        >
          {L("hostEvidence.sync")}
        </Button>
      </div>

      <AdvancedSection
        title={L("hostEvidence.packages", { count: hostEvidenceSyncs.length })}
        description={L("hostEvidence.packagesHint")}
      >
        {hostEvidenceSyncs.length ? (
          <Table<HostRunEvidenceSyncRecord>
            size="small"
            rowKey="sync_id"
            columns={syncColumns}
            dataSource={hostEvidenceSyncs}
            pagination={packagePaging.pagination}
            onRow={(row) => ({ onClick: () => setSelectedSyncId(row.sync_id) })}
          />
        ) : (
          <Empty description={L("hostEvidence.noPackages")} />
        )}
        {selectedSyncDetail ? (
          <div className="host-evidence-detail">
            <strong>{L("hostEvidence.detail")}</strong>
            <dl>
              <dt>{L("hostEvidence.column.syncedAt")}</dt>
              <dd>{formatTimestamp(selectedSyncDetail.sync.synced_at)}</dd>
              <dt>{L("hostEvidence.column.checkpoints")}</dt>
              <dd>{selectedSyncDetail.sync.checkpoint_count}</dd>
              <dt>{L("hostEvidence.column.artifacts")}</dt>
              <dd>{selectedSyncDetail.sync.artifact_count}</dd>
              <dt>{L("hostEvidence.runDir")}</dt>
              <dd>
                <Tooltip title={selectedSyncDetail.sync.run_dir}>
                  <code>{compact(selectedSyncDetail.sync.run_dir || "-", 72)}</code>
                </Tooltip>
              </dd>
              <dt>{L("hostEvidence.selectedSyncId")}</dt>
              <dd>
                <code>{selectedSyncDetail.sync.sync_id}</code>
              </dd>
            </dl>
          </div>
        ) : null}
      </AdvancedSection>

      <AdvancedSection
        title={L("hostEvidence.artifactsTitle", { count: artifacts.length })}
        description={L("hostEvidence.artifactsHint")}
      >
        <div className="host-evidence-toolbar">
          <Space wrap>
            <Input.Search
              allowClear
              value={artifactQuery}
              onChange={(event) => setArtifactQuery(event.target.value)}
              placeholder={L("hostEvidence.searchArtifacts")}
            />
          </Space>
        </div>
        <Table
          size="small"
          rowKey="rowKey"
          columns={artifactColumns}
          dataSource={rows}
          scroll={{ x: 900 }}
          pagination={artifactPaging.pagination}
          locale={{ emptyText: <Empty description={L("hostEvidence.noArtifacts")} /> }}
        />
      </AdvancedSection>
    </Panel>
  );
}
