import {
  AppstoreOutlined,
  EditOutlined,
  FileTextOutlined,
  FolderOpenOutlined,
  MessageOutlined,
  PlusOutlined,
  RadarChartOutlined,
  ReloadOutlined,
  SafetyCertificateOutlined,
  SettingOutlined,
} from "@ant-design/icons";
import { Alert, App as AntApp, Button, Empty, Input, Space, Tag, Typography } from "antd";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo, useState } from "react";

import { ProductProjectContextBar } from "../../components/product-project-context-bar";
import { ProductRunCard } from "../../components/product-run-card";
import { ProductLoadingPanel, ProductMessagePanel, ProductRetryPanel } from "../../components/product-state-panel";
import { WorkspaceOverview } from "../../components/product-workspace";
import { Badge } from "../../components/ui";
import { useI18n } from "../../i18n";
import { productApi } from "../../product/product-api";
import { productQueryKeys } from "../../product/product-query-keys";
import { projectResourceLabel } from "../../product/resource-labels";
import { rememberSelectedRun } from "../../product/handoff";
import { formatCount } from "../../product/number-format";
import { formatTimestamp } from "../../product/time-format";
import { useProductProjects } from "../../product/use-product-projects";
import type { WorkspaceId } from "../../product/workspaces";
import type { ProductResourcePolicy, ProductView } from "../../types/product-v3";
import { ProjectFormDrawer, type ProjectFormSubmission } from "./ProjectFormDrawer";
import { ProjectMaterialsPanel } from "./ProjectMaterialsPanel";
import { ProjectOverviewPanel } from "./ProjectOverviewPanel";
import { ProjectResourcePolicyDrawer } from "./ProjectResourcePolicyDrawer";

const { Text, Paragraph } = Typography;
const BUILTIN_REASON_KEYS: Record<string, string> = {
  "project configuration initialized": "r3.projects.reason.initialized",
  "project created": "r3.projects.reason.created",
  "assessment focus updated": "r3.projects.reason.assessmentFocusUpdated",
  "assessment focus updated from project overview": "r3.projects.reason.assessmentFocusUpdated",
  "assessment focus updated from project management": "r3.projects.reason.assessmentFocusUpdated",
  "project authorization updated": "r3.projects.reason.authorizationUpdated",
  "project authorization updated from project management": "r3.projects.reason.authorizationUpdated",
  "project resource policy update": "r3.projects.reason.resourcePolicyUpdated",
  "project resource policy updated": "r3.projects.reason.resourcePolicyUpdated",
  "project resource policy updated from project management": "r3.projects.reason.resourcePolicyUpdated",
  "scope expanded": "r3.projects.reason.scopeExpanded",
  "project scope expanded": "r3.projects.reason.scopeExpanded",
  "project updated": "r3.projects.reason.updated",
};

function configReasonLabel(L: (key: string) => string, reason: string): string {
  const key = BUILTIN_REASON_KEYS[reason.trim().toLowerCase()];
  return key ? L(key) : reason;
}

function resourceModeLabel(L: (key: string) => string, policy: ProductResourcePolicy, category: keyof ProductResourcePolicy): string {
  if (category === "schema_version") return "";
  const selection = policy[category];
  if (selection.mode === "none") return L("r3.projects.resourceNone");
  if (selection.mode === "all_installed") return L("r3.projects.resourceAllInstalled");
  return `${L("r3.projects.resourceAllowlist")} (${selection.ids.length})`;
}

export function ProjectManagementPage({
  currentProjectId,
  onSelectProject,
  onOpenWorkspace,
}: {
  currentProjectId: string;
  onSelectProject: (projectId: string) => void;
  onOpenWorkspace?: (workspace: WorkspaceId) => void;
}) {
  const { L } = useI18n();
  const { message } = AntApp.useApp();
  const queryClient = useQueryClient();
  const projectsQuery = useProductProjects();
  const projects = projectsQuery.projects;
  const selected = projects.find((item) => item.project_id === currentProjectId) || null;
  const [search, setSearch] = useState("");
  const [createOpen, setCreateOpen] = useState(false);
  const [editOpen, setEditOpen] = useState(false);
  const [policyOpen, setPolicyOpen] = useState(false);
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState("");

  const readModelQuery = useQuery({
    queryKey: productQueryKeys.readModel(currentProjectId),
    queryFn: () => productApi.getProjectReadModel(currentProjectId),
    enabled: Boolean(selected),
    refetchInterval: 8000,
  });
  const snapshotsQuery = useQuery({
    queryKey: productQueryKeys.configSnapshots(currentProjectId),
    queryFn: () => productApi.configSnapshots(currentProjectId, 20),
    enabled: Boolean(selected),
  });
  const resourceOptionsQuery = useQuery({
    queryKey: productQueryKeys.resourceOptions(currentProjectId),
    queryFn: () => productApi.resourceOptions(currentProjectId),
    enabled: Boolean(selected),
  });

  const filteredProjects = useMemo(() => {
    const query = search.trim().toLowerCase();
    if (!query) return projects;
    return projects.filter((project) => {
      const roots = project.config_snapshot.scope_snapshot.allowed_roots || [];
      return project.title.toLowerCase().includes(query)
        || project.project_id.toLowerCase().includes(query)
        || roots.some((root) => root.toLowerCase().includes(query));
    });
  }, [projects, search]);

  const invalidateProject = async (projectId: string) => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: productQueryKeys.projects }),
      queryClient.invalidateQueries({ queryKey: productQueryKeys.readModel(projectId) }),
      queryClient.invalidateQueries({ queryKey: productQueryKeys.resourceOptions(projectId) }),
      queryClient.invalidateQueries({ queryKey: productQueryKeys.configSnapshots(projectId) }),
    ]);
  };

  const handleCreate = async (values: ProjectFormSubmission) => {
    setSaving(true);
    setFormError("");
    try {
      const created = await productApi.createProject({
        project_id: values.projectId || undefined,
        title: values.title,
        targets: values.targets,
        risk_mode: values.riskMode,
        objectives: values.objectives,
        roe_notes: values.roeNotes,
        quotas: values.quotas,
      });
      await invalidateProject(created.project_id);
      onSelectProject(created.project_id);
      setCreateOpen(false);
      message.success(L("r3.projects.created"));
    } catch (error) {
      setFormError((error as Error).message);
    } finally {
      setSaving(false);
    }
  };

  const handleEdit = async (values: ProjectFormSubmission) => {
    if (!selected) return;
    setSaving(true);
    setFormError("");
    try {
      await productApi.updateProject(selected.project_id, {
        title: values.title,
        risk_mode: values.riskMode,
        quotas: values.quotas,
        roe_notes: values.roeNotes,
        objectives: values.objectives,
        new_roots: values.newTargets,
        reason: L("r3.projects.editReason"),
      });
      await invalidateProject(selected.project_id);
      setEditOpen(false);
      message.success(values.newTargets.length ? L("r3.projects.scopeExpanded") : L("r3.projects.renamed"));
    } catch (error) {
      setFormError((error as Error).message);
    } finally {
      setSaving(false);
    }
  };

  const handleResourcePolicy = async (policy: ProductResourcePolicy) => {
    if (!selected) return;
    setSaving(true);
    setFormError("");
    try {
      await productApi.updateResourcePolicy(selected.project_id, policy, L("r3.projects.policyReason"));
      await invalidateProject(selected.project_id);
      setPolicyOpen(false);
      message.success(L("r3.projects.policySaved"));
    } catch (error) {
      setFormError((error as Error).message);
    } finally {
      setSaving(false);
    }
  };

  const readModel = readModelQuery.data;
  const roots = selected?.config_snapshot.scope_snapshot.allowed_roots || [];
  const recentRuns = readModel?.runs.slice(0, 3) || [];

  return (
    <div className="span-12 r3-page r3-projects-page">
      <WorkspaceOverview
        eyebrow={L("r3.projects.eyebrow")}
        title={L("r3.projects.title")}
        description={L("r3.projects.description")}
        metrics={[
          { label: L("r3.projects.metricProjects"), value: formatCount(projects.length) },
          { label: L("r3.projects.metricRuns"), value: selected ? formatCount(selected.run_count) : L("r3.common.notAvailable") },
          { label: L("r3.projects.metricSessions"), value: selected ? formatCount(selected.work_session_count) : L("r3.common.notAvailable") },
          { label: L("r3.projects.metricVersion"), value: selected ? `v${selected.config_snapshot.version}` : L("r3.common.notAvailable") },
        ]}
        actions={(
          <Space wrap>
            <Button icon={<ReloadOutlined />} loading={projectsQuery.isFetching} onClick={() => void projectsQuery.refetch()}>
              {L("r3.common.refresh")}
            </Button>
            <Button type="primary" icon={<PlusOutlined />} onClick={() => { setFormError(""); setCreateOpen(true); }}>
              {L("r3.projects.newProject")}
            </Button>
          </Space>
        )}
      />

      <ProductProjectContextBar
        projects={projects}
        currentProjectId={currentProjectId}
        onSelectProject={onSelectProject}
        onOpenProjects={() => window.scrollTo({ top: 0, behavior: "smooth" })}
        loading={projectsQuery.isFetching}
      />

      {projectsQuery.isLoading ? <ProductLoadingPanel label={L("r3.state.loadingTitle")} /> : null}
      {projectsQuery.isError ? (
        <ProductRetryPanel
          title={L("r3.projects.listEmpty")}
          description={(projectsQuery.error as Error).message}
          retryLabel={L("r3.common.retry")}
          onRetry={() => void projectsQuery.refetch()}
        />
      ) : null}

      {!projectsQuery.isLoading && !projectsQuery.isError ? (
        <div className="span-12 r3-projects-layout">
          <section className="panel span-4 r3-project-list-panel">
            <div className="panel-head">
              <div>
                <p className="eyebrow">{L("r3.projects.listTitle")}</p>
                <h2>{L("r3.projects.listTitle")}</h2>
              </div>
            </div>
            <Input
              allowClear
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder={L("r3.projects.searchPlaceholder")}
              aria-label={L("r3.projects.searchPlaceholder")}
              className="r3-search-input"
            />
            {filteredProjects.length ? (
              <div className="r3-project-list" role="list">
                {filteredProjects.map((project) => (
                  <button
                    key={project.project_id}
                    type="button"
                    className={`r3-project-list-card${project.project_id === currentProjectId ? " selected" : ""}`}
                    aria-pressed={project.project_id === currentProjectId}
                    onClick={() => onSelectProject(project.project_id)}
                  >
                    <span className="r3-project-list-card-head">
                      <AppstoreOutlined aria-hidden />
                      <strong>{project.title || project.project_id}</strong>
                      {project.project_id === currentProjectId ? <Badge tone="info">{L("r3.projects.selected")}</Badge> : null}
                    </span>
                    <span className="r3-project-list-roots">
                      {project.config_snapshot.scope_snapshot.allowed_roots.slice(0, 2).join(" · ")}
                      {project.config_snapshot.scope_snapshot.allowed_roots.length > 2
                        ? ` · ${L("r3.context.moreRoots", { count: project.config_snapshot.scope_snapshot.allowed_roots.length - 2 })}`
                        : ""}
                    </span>
                    <span className="r3-project-list-meta">
                      <span>{L("r3.context.version", { version: project.config_snapshot.version })}</span>
                      <span>{formatCount(project.run_count)} {L("r3.projects.metricRuns")}</span>
                      <span>{formatCount(project.work_session_count)} {L("r3.projects.metricSessions")}</span>
                    </span>
                    <Text type="secondary" className="r3-meta">{formatTimestamp(project.created_at)}</Text>
                  </button>
                ))}
              </div>
            ) : (
              <Empty
                image={Empty.PRESENTED_IMAGE_SIMPLE}
                description={projects.length ? L("r3.projects.listNoMatch") : L("r3.projects.listEmpty")}
              />
            )}
          </section>

          <div className="span-8 r3-project-detail-stack">
            {!selected ? (
              <ProductMessagePanel
                tone="info"
                title={L("r3.context.noProjectTitle")}
                description={projects.length ? L("r3.projects.selectPrompt") : L("r3.context.noProjectHint")}
                action={<Button type="primary" icon={<PlusOutlined />} onClick={() => setCreateOpen(true)}>{L("r3.projects.newProject")}</Button>}
              />
            ) : (
              <>
                <section className="panel r3-project-detail-card">
                  <div className="panel-head">
                    <div>
                      <p className="eyebrow">{L("r3.projects.eyebrow")}</p>
                      <h2>{selected.title || selected.project_id}</h2>
                    </div>
                    <Space wrap>
                      <Button icon={<EditOutlined />} onClick={() => { setFormError(""); setEditOpen(true); }}>{L("r3.common.edit")}</Button>
                      <Button icon={<FolderOpenOutlined />} onClick={() => onOpenWorkspace?.("project_tasks")}>{L("r3.common.openTasks")}</Button>
                    </Space>
                  </div>
                  <div className="r3-scope-block">
                    <Space wrap>
                      <Tag color="blue">{L("r3.context.version", { version: selected.config_snapshot.version })}</Tag>
                      <Tag><SafetyCertificateOutlined /> {L(`r3.risk.${selected.config_snapshot.scope_snapshot.risk_mode}`)}</Tag>
                    </Space>
                    <Text type="secondary">{L("r3.projects.scopeRoots")}</Text>
                    <div className="r3-tag-list">
                      {roots.map((root) => <Tag key={root}>{root}</Tag>)}
                    </div>
                    <Text type="secondary">{L("r3.projects.objectives")}</Text>
                    <Paragraph>{selected.config_snapshot.scope_snapshot.objectives || L("r3.common.notAvailable")}</Paragraph>
                    <Text type="secondary">{L("r3.projects.roeNotes")}</Text>
                    <Paragraph>{selected.config_snapshot.scope_snapshot.roe_notes || L("r3.projects.noRoe")}</Paragraph>
                  </div>
                  <div className="r3-detail-actions">
                    <Button icon={<MessageOutlined />} onClick={() => onOpenWorkspace?.("agent_chat")}>{L("r3.projects.openAgent")}</Button>
                    <Button icon={<RadarChartOutlined />} onClick={() => onOpenWorkspace?.("professional")}>{L("r3.projects.openProfessional")}</Button>
                  </div>
                </section>

                <ProjectOverviewPanel
                  project={selected}
                  onOpenWorkspace={onOpenWorkspace}
                />

                <section className="panel r3-project-resource-card">
                  <div className="panel-head">
                    <div>
                      <p className="eyebrow">{L("r3.projects.resourceTitle")}</p>
                      <h2>{L("r3.projects.resourceTitle")}</h2>
                    </div>
                    <Button icon={<SettingOutlined />} onClick={() => { setFormError(""); setPolicyOpen(true); }} loading={resourceOptionsQuery.isFetching}>
                      {L("r3.projects.editResources")}
                    </Button>
                  </div>
                  <Paragraph type="secondary">{L("r3.projects.resourceHint")}</Paragraph>
                  {resourceOptionsQuery.isError ? (
                    <Alert
                      type="warning"
                      showIcon
                      message={L("r3.projects.resourceLoadFailed")}
                      description={(resourceOptionsQuery.error as Error).message}
                      action={<Button size="small" onClick={() => void resourceOptionsQuery.refetch()}>{L("r3.common.retry")}</Button>}
                    />
                  ) : (
                    <div className="r3-resource-grid">
                      {(["capability_packs", "environment_profiles", "skills", "mcp_connectors", "knowledge_collections"] as const).map((category) => {
                        const selection = selected.config_snapshot.resource_policy[category];
                        return (
                          <div className="r3-resource-row" key={category}>
                            <div>
                              <strong>{L(`r3.projects.resource.category.${category}`)}</strong>
                              <Text type="secondary">{resourceModeLabel(L, selected.config_snapshot.resource_policy, category)}</Text>
                            </div>
                            <div className="r3-tag-list">
                              {selection.mode === "all_installed"
                                ? <Tag>{L("r3.projects.resourceAllInstalled")}</Tag>
                                : selection.ids.slice(0, 6).map((id) => (
                                  <Tag key={id} title={id}>{projectResourceLabel(L, category, id)}</Tag>
                                ))}
                              {selection.ids.length > 6 ? (
                                <Tag title={selection.ids.slice(6).join(", ")}>+{selection.ids.length - 6}</Tag>
                              ) : null}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </section>

                <ProjectMaterialsPanel projectId={selected.project_id} />

                <section className="panel r3-project-overview-card">
                  <div className="panel-head">
                    <div>
                      <p className="eyebrow">{L("r3.projects.overviewTitle")}</p>
                      <h2>{L("r3.projects.overviewTitle")}</h2>
                    </div>
                    <Button icon={<FileTextOutlined />} onClick={() => onOpenWorkspace?.("reports")}>{L("r3.common.openReports")}</Button>
                  </div>
                  {readModelQuery.isLoading ? <ProductLoadingPanel label={L("r3.state.loadingTitle")} /> : null}
                  {readModelQuery.isError ? (
                    <Alert
                      type="warning"
                      showIcon
                      message={L("r3.projects.overviewFailed")}
                      description={(readModelQuery.error as Error).message}
                      action={<Button size="small" onClick={() => void readModelQuery.refetch()}>{L("r3.common.retry")}</Button>}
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
                    {snapshotsQuery.isError ? (
                      <Alert
                        type="warning"
                        showIcon
                        message={L("r3.projects.configLoadFailed")}
                        action={<Button size="small" onClick={() => void snapshotsQuery.refetch()}>{L("r3.common.retry")}</Button>}
                      />
                    ) : null}
                    {snapshotsQuery.data?.slice(0, 5).map((snapshot) => (
                      <div className="r3-config-row" key={snapshot.config_snapshot_id}>
                        <Tag>{`v${snapshot.version}`}</Tag>
                        <span>{snapshot.reason ? configReasonLabel(L, snapshot.reason) : snapshot.scope_snapshot.title}</span>
                        <Text type="secondary">{formatTimestamp(snapshot.created_at)}</Text>
                      </div>
                    ))}
                  </div>
                </section>
              </>
            )}
          </div>
        </div>
      ) : null}

      <ProjectFormDrawer
        open={createOpen}
        mode="create"
        submitting={saving}
        error={formError}
        onClose={() => setCreateOpen(false)}
        onSubmit={handleCreate}
      />
      <ProjectFormDrawer
        open={editOpen}
        mode="edit"
        project={selected}
        submitting={saving}
        error={formError}
        onClose={() => setEditOpen(false)}
        onSubmit={handleEdit}
      />
      <ProjectResourcePolicyDrawer
        open={policyOpen}
        projectId={selected?.project_id || ""}
        options={resourceOptionsQuery.data}
        submitting={saving}
        error={formError}
        onClose={() => setPolicyOpen(false)}
        onSubmit={handleResourcePolicy}
      />
    </div>
  );
}
