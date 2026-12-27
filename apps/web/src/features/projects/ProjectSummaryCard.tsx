import { FileTextOutlined } from "@ant-design/icons";
import { Alert, Button, Tag, Typography } from "antd";

import { ProductRunCard } from "../../components/product-run-card";
import { ProductLoadingPanel } from "../../components/product-state-panel";
import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import { rememberSelectedRun } from "../../product/handoff";
import { formatCount } from "../../product/number-format";
import { formatTimestamp } from "../../product/time-format";
import type { WorkspaceId } from "../../product/workspaces";
import type { ProductConfigSnapshot, ProductReadModel } from "../../types/product-v3";
import { configReasonLabel } from "./project-config-reasons";

const { Text } = Typography;

export function ProjectSummaryCard({
  readModel,
  readModelLoading,
  readModelError,
  snapshots,
  snapshotsError,
  onRetryReadModel,
  onRetrySnapshots,
  onOpenWorkspace,
}: {
  readModel: ProductReadModel | undefined;
  readModelLoading: boolean;
  readModelError: unknown;
  snapshots: ProductConfigSnapshot[] | undefined;
  snapshotsError: boolean;
  onRetryReadModel: () => void;
  onRetrySnapshots: () => void;
  onOpenWorkspace?: (workspace: WorkspaceId) => void;
}) {
  const { L } = useI18n();
  const recentRuns = readModel?.runs.slice(0, 3) || [];

  return (
    <section className="panel r3-project-overview-card">
      <div className="panel-head">
        <div>
          <p className="eyebrow">{L("r3.projects.overviewTitle")}</p>
          <h2>{L("r3.projects.overviewTitle")}</h2>
        </div>
        <Button icon={<FileTextOutlined />} onClick={() => onOpenWorkspace?.("reports")}>
          {L("r3.common.openReports")}
        </Button>
      </div>
      {readModelLoading ? <ProductLoadingPanel label={L("r3.state.loadingTitle")} /> : null}
      {readModelError ? (
        <Alert
          type="warning"
          showIcon
          title={L("r3.projects.overviewFailed")}
          description={userFacingErrorMessage(readModelError, L)}
          action={<Button size="small" onClick={onRetryReadModel}>{L("r3.common.retry")}</Button>}
        />
      ) : readModel ? (
        <>
          <div className="r3-metric-strip">
            <div><strong>{formatCount(readModel.assets.length)}</strong><span>{L("r3.projects.overviewAssets")}</span></div>
            <div><strong>{formatCount(readModel.findings.length)}</strong><span>{L("r3.projects.overviewFindings")}</span></div>
            <div><strong>{formatCount(readModel.reports.filter((item) => item.status === "final").length)}</strong><span>{L("r3.projects.overviewReports")}</span></div>
            <div><strong>{formatCount(readModel.run_count)}</strong><span>{L("r3.projects.overviewRuns")}</span></div>
          </div>
          <div className="r3-project-recent-runs">
            <Text strong>{L("r3.projects.overviewRuns")}</Text>
            {recentRuns.length ? recentRuns.map((run) => (
              <ProductRunCard
                key={run.run_id}
                run={run}
                onSelect={() => {
                  rememberSelectedRun(run.run_id);
                  onOpenWorkspace?.("project_tasks");
                }}
                compact
              />
            )) : <Text type="secondary">{L("r3.projects.overviewNoRuns")}</Text>}
          </div>
        </>
      ) : null}
      <div className="r3-config-history">
        <Text strong>{L("r3.projects.configTitle")}</Text>
        <Text type="secondary">{L("r3.projects.configHint")}</Text>
        {snapshotsError ? (
          <Alert
            type="warning"
            showIcon
            title={L("r3.projects.configLoadFailed")}
            action={<Button size="small" onClick={onRetrySnapshots}>{L("r3.common.retry")}</Button>}
          />
        ) : null}
        {snapshots?.slice(0, 5).map((snapshot) => (
          <div className="r3-config-row" key={snapshot.config_snapshot_id}>
            <Tag>{`v${snapshot.version}`}</Tag>
            <span>{snapshot.reason ? configReasonLabel(L, snapshot.reason) : snapshot.scope_snapshot.title}</span>
            <Text type="secondary">{formatTimestamp(snapshot.created_at)}</Text>
          </div>
        ))}
      </div>
    </section>
  );
}
