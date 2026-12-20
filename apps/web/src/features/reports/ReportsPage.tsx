import { FolderOpenOutlined, ReloadOutlined } from "@ant-design/icons";
import { Button, Empty, Space, Tag, Typography } from "antd";
import { useQuery } from "@tanstack/react-query";
import { useMemo } from "react";

import { api } from "../../api";
import { Panel } from "../../components/ui";
import { WorkspaceOverview } from "../../components/product-workspace";
import { ProductProjectContextBar } from "../../components/product-project-context-bar";
import { RuntimeV3RunsPanel } from "../../components/runtime-v3-runs-panel";
import { useI18n } from "../../i18n";
import { useProductProjects } from "../../product/use-product-projects";
import type { WorkspaceId } from "../../product/workspaces";
import type { RuntimeV3RunSummary } from "../../types";

const { Paragraph, Text } = Typography;

type ReportsPageProps = {
  currentProjectId?: string;
  onSelectProject?: (projectId: string) => void;
  onOpenWorkspace?: (workspace: WorkspaceId) => void;
};

export function ReportsPage({
  currentProjectId = "",
  onSelectProject,
  onOpenWorkspace,
}: ReportsPageProps) {
  const { L } = useI18n();
  const projectsQuery = useProductProjects();
  const projects = projectsQuery.projects;
  const selectedProject = projects.find((item) => item.project_id === currentProjectId) || null;
  const runsQuery = useQuery({
    queryKey: ["runtime-v3-runs", currentProjectId || "all"],
    queryFn: () => api.runtimeV3Runs(100, currentProjectId) as Promise<RuntimeV3RunSummary[]>,
    enabled: Boolean(currentProjectId),
    refetchInterval: 4000,
  });
  const runs = useMemo(() => runsQuery.data || [], [runsQuery.data]);
  const evidenceTotal = runs.reduce((total, run) => total + Number(run.evidence_count || 0), 0);
  const finalReports = runs.filter((run) => run.report_status === "final").length;
  const activeRuns = runs.filter((run) => ["planned", "running", "paused"].includes(run.status)).length;

  return (
    <div className="span-12 runtime-v3-page-stack">
      <WorkspaceOverview
        eyebrow={L("runtimeV3.reports.eyebrow")}
        title={L("runtimeV3.reports.title")}
        description={L("runtimeV3.reports.description")}
        metrics={[
          { label: L("runtimeV3.runs.total"), value: runs.length },
          { label: L("runtimeV3.runs.evidence"), value: evidenceTotal },
          { label: L("runtimeV3.runs.finalReports"), value: finalReports },
          { label: L("runtimeV3.runs.active"), value: activeRuns },
        ]}
        actions={(
          <Space wrap>
            <Button
              icon={<ReloadOutlined />}
              loading={runsQuery.isFetching}
              onClick={() => void runsQuery.refetch()}
            >
              {L("common.refresh")}
            </Button>
            <Button icon={<FolderOpenOutlined />} onClick={() => onOpenWorkspace?.("project_tasks")}>
              {L("runtimeV3.reports.openTaskCenter")}
            </Button>
          </Space>
        )}
      />

      <ProductProjectContextBar
        projects={projects}
        currentProjectId={currentProjectId}
        onSelectProject={(projectId) => onSelectProject?.(projectId)}
        onOpenProjects={() => window.scrollTo({ top: 0, behavior: "smooth" })}
        loading={projectsQuery.isFetching}
      />

      <section className="panel span-12 runtime-v3-reports-banner">
        <div className="runtime-v3-reports-banner-copy">
          <p className="eyebrow">{L("runtimeV3.reports.scopeEyebrow")}</p>
          <h2>{selectedProject?.title || L("runtimeV3.reports.noMission")}</h2>
          {selectedProject ? (
            <Text code>{selectedProject.config_snapshot.scope_snapshot.allowed_roots[0] || selectedProject.project_id}</Text>
          ) : null}
          <Paragraph>{L("runtimeV3.reports.canonicalHint")}</Paragraph>
        </div>
        <div className="runtime-v3-reports-banner-status">
          <Tag color="green">{L("runtimeV3.reports.live")}</Tag>
        </div>
      </section>

      {currentProjectId ? (
        <RuntimeV3RunsPanel projectId={currentProjectId} />
      ) : (
        <Panel span="span-12" eyebrow={L("runtimeV3.reports.eyebrow")} title={L("runtimeV3.reports.noEngagement")}>
          <Empty
            image={Empty.PRESENTED_IMAGE_SIMPLE}
            description={L("runtimeV3.reports.noEngagementHint")}
          />
        </Panel>
      )}
    </div>
  );
}
