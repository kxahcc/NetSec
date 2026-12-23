import { FolderOpenOutlined, ReloadOutlined } from "@ant-design/icons";
import { Alert, Button, Collapse, Empty, Pagination, Select, Space, Tag, Typography } from "antd";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";

import { api } from "../../api";
import { ProductAgentTree } from "../../components/product-agent-tree";
import { ProductProjectContextBar } from "../../components/product-project-context-bar";
import { ProductRunCard } from "../../components/product-run-card";
import { ProductLoadingPanel, ProductMessagePanel } from "../../components/product-state-panel";
import { RuntimeV3RunPanel } from "../../components/runtime-v3-run-panel";
import { SustainedOperationPanel } from "../../components/sustained-operation-panel";
import { WorkspaceOverview } from "../../components/product-workspace";
import {
  runtimeV3EnvironmentProfileLabel,
  runtimeV3DeliveryModeLabel,
  runtimeV3PresetLabel,
  runtimeV3ReportStatusLabel,
  runtimeV3TerminalReasonLabel,
  runtimeV3RoleLabel,
  runtimeV3StatusLabel,
  runtimeV3StatusTone,
  runtimeV3TaskTypeLabel,
  runtimeV3ToneColor,
} from "../../components/runtime-v3-format";
import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import {
  consumeSelectedRun,
  rememberSelectedWorkSession,
} from "../../product/handoff";
import { formatCount } from "../../product/number-format";
import { productApi } from "../../product/product-api";
import { productQueryKeys } from "../../product/product-query-keys";
import { formatTimestamp } from "../../product/time-format";
import { useProductProjects } from "../../product/use-product-projects";
import type { WorkspaceId } from "../../product/workspaces";
import type { RuntimeV3CatalogResponse } from "../../types/runtime-v3";

const { Paragraph, Text } = Typography;

const SOURCE_OPTIONS = ["agent_chat", "professional_task"];
const STATUS_OPTIONS = ["planned", "running", "paused", "succeeded", "partial", "failed", "cancelled"];
const PAGE_SIZE = 50;

function deliveryLabel(L: (key: string) => string, mode: string): string {
  return runtimeV3DeliveryModeLabel(L, mode);
}

function presetLabel(L: (key: string) => string, presetId: string): string {
  return presetId ? runtimeV3PresetLabel(L, presetId) : "";
}

function sourceLabel(L: (key: string) => string, sourceKind: string): string {
  if (sourceKind === "agent_chat") return L("r3.tasks.sourceAgentChat");
  if (sourceKind === "professional_task") return L("r3.tasks.sourceProfessional");
  return sourceKind || L("r3.common.unknown");
}

export function ProjectTasksPage({
  currentProjectId,
  onSelectProject,
  onOpenWorkspace,
}: {
  currentProjectId: string;
  onSelectProject: (projectId: string) => void;
  onOpenWorkspace?: (workspace: WorkspaceId) => void;
}) {
  const { L } = useI18n();
  const projectsQuery = useProductProjects();
  const projects = projectsQuery.projects;
  const currentProject = projects.find((item) => item.project_id === currentProjectId) || null;
  const [sourceKind, setSourceKind] = useState("");
  const [status, setStatus] = useState("");
  const [taskType, setTaskType] = useState("");
  const [continuityMode, setContinuityMode] = useState("");
  const [deliveryMode, setDeliveryMode] = useState("");
  const [selectedRunId, setSelectedRunId] = useState("");
  const [page, setPage] = useState(0);
  const [handedRunId, setHandedRunId] = useState(() => consumeSelectedRun());
  const detailRef = useRef<HTMLElement | null>(null);
  const shouldScrollDetail = useRef(false);

  useEffect(() => {
    setSelectedRunId("");
    setSourceKind("");
    setStatus("");
    setTaskType("");
    setContinuityMode("");
    setDeliveryMode("");
    setPage(0);
  }, [currentProjectId]);

  useEffect(() => {
    setPage(0);
    setSelectedRunId("");
  }, [continuityMode, deliveryMode, sourceKind, status, taskType]);

  const catalogQuery = useQuery({
    queryKey: ["runtime-v3-catalog", currentProjectId],
    queryFn: () => api.runtimeV3Catalog(currentProjectId) as Promise<RuntimeV3CatalogResponse>,
    enabled: Boolean(currentProjectId),
  });
  const filters = useMemo(() => ({
    sourceKind,
    status,
    taskType,
    continuityMode,
    deliveryMode,
    offset: page * PAGE_SIZE,
    limit: PAGE_SIZE,
  }), [continuityMode, deliveryMode, page, sourceKind, status, taskType]);
  const tasksQuery = useQuery({
    queryKey: productQueryKeys.tasks(currentProjectId, filters),
    queryFn: () => productApi.getProjectTasks(currentProjectId, filters),
    enabled: Boolean(currentProjectId),
    refetchInterval: 4000,
  });
  const tasks = tasksQuery.data?.tasks || [];
  const total = tasksQuery.data?.total || 0;
  const selectedTask = tasks.find((task) => task.run_id === selectedRunId) || null;

  const selectRun = (runId: string) => {
    shouldScrollDetail.current = true;
    setSelectedRunId(runId);
  };

  useEffect(() => {
    if (!shouldScrollDetail.current) return;
    shouldScrollDetail.current = false;
    if (!window.matchMedia("(max-width: 1080px)").matches) return;
    window.requestAnimationFrame(() => {
      detailRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  }, [selectedRunId]);

  useEffect(() => {
    if (!tasks.length) {
      if (selectedRunId) setSelectedRunId("");
      return;
    }
    if (handedRunId && tasks.some((task) => task.run_id === handedRunId)) {
      setSelectedRunId(handedRunId);
      setHandedRunId("");
      return;
    }
    if (selectedRunId && tasks.some((task) => task.run_id === selectedRunId)) return;
    setSelectedRunId(tasks[0].run_id);
  }, [handedRunId, selectedRunId, tasks]);

  if (!currentProjectId) {
    return (
      <div className="span-12 r3-page r3-task-page">
        <WorkspaceOverview
          eyebrow={L("r3.tasks.eyebrow")}
          title={L("r3.tasks.title")}
          description={L("r3.tasks.description")}
          metrics={[{ label: L("r3.context.currentProject"), value: L("r3.common.noProject") }]}
        />
        <ProductProjectContextBar
          projects={projects}
          currentProjectId={currentProjectId}
          onSelectProject={onSelectProject}
          onOpenProjects={() => onOpenWorkspace?.("projects")}
        />
        <ProductMessagePanel
          tone="info"
          title={L("r3.context.noProjectTitle")}
          description={L("r3.context.noProjectHint")}
          action={<Button type="primary" onClick={() => onOpenWorkspace?.("projects")}>{L("r3.common.openProjects")}</Button>}
        />
      </div>
    );
  }

  const sourceOptions = SOURCE_OPTIONS.map((value) => ({ value, label: sourceLabel(L, value) }));
  const deliveryModes = catalogQuery.data?.delivery_modes || [];
  const continuityModes = catalogQuery.data?.continuity_modes || [];
  const totalMetric = tasksQuery.isLoading
    ? L("r3.common.loading")
    : tasksQuery.isError
      ? L("r3.common.notAvailable")
      : formatCount(total);

  const openSource = () => {
    if (!selectedTask) return;
    const professional = selectedTask.work_session_kind === "professional_task"
      || selectedTask.source_kind === "professional_task";
    const workspace: WorkspaceId = professional ? "professional" : "agent_chat";
    if (selectedTask.work_session_id) {
      rememberSelectedWorkSession(professional ? "professional_task" : "agent_chat", selectedTask.work_session_id);
    }
    onOpenWorkspace?.(workspace);
  };

  return (
    <div className="span-12 r3-page r3-task-page">
      <WorkspaceOverview
        eyebrow={L("r3.tasks.eyebrow")}
        title={L("r3.tasks.title")}
        description={L("r3.tasks.description")}
        metrics={[
          { label: L("r3.context.currentProject"), value: currentProject?.title || currentProjectId },
          { label: L("r3.tasks.listTitle"), value: totalMetric },
          { label: L("r3.tasks.filterSource"), value: sourceKind ? sourceLabel(L, sourceKind) : L("r3.tasks.all") },
          { label: L("r3.tasks.filterStatus"), value: status ? runtimeV3StatusLabel(L, status) : L("r3.tasks.all") },
        ]}
        actions={(
          <Space wrap>
            <Button icon={<ReloadOutlined />} loading={tasksQuery.isFetching} onClick={() => void tasksQuery.refetch()}>{L("r3.common.refresh")}</Button>
            <Button icon={<FolderOpenOutlined />} onClick={() => onOpenWorkspace?.("agent_chat")}>{L("r3.tasks.sourceAgentChat")}</Button>
            <Button icon={<FolderOpenOutlined />} onClick={() => onOpenWorkspace?.("professional")}>{L("r3.tasks.sourceProfessional")}</Button>
          </Space>
        )}
      />

      <ProductProjectContextBar
        projects={projects}
        currentProjectId={currentProjectId}
        onSelectProject={onSelectProject}
        onOpenProjects={() => onOpenWorkspace?.("projects")}
        loading={projectsQuery.isFetching}
      />

      <div className="span-12 r3-task-layout">
        <section className="panel r3-task-list-panel" aria-label={L("r3.tasks.listTitle")}>
          <div className="panel-head">
            <div><p className="eyebrow">{L("r3.tasks.listTitle")}</p><h2>{L("r3.tasks.listTitle")}</h2></div>
          </div>
          <div className="r3-task-filters">
            <Select aria-label={L("r3.tasks.filterSource")} allowClear value={sourceKind || undefined} placeholder={L("r3.tasks.filterSource")} options={sourceOptions} onChange={(value) => setSourceKind(value || "")} />
            <Select aria-label={L("r3.tasks.filterStatus")} allowClear value={status || undefined} placeholder={L("r3.tasks.filterStatus")} options={STATUS_OPTIONS.map((value) => ({ value, label: runtimeV3StatusLabel(L, value) }))} onChange={(value) => setStatus(value || "")} />
            <Select aria-label={L("r3.tasks.filterTaskType")} allowClear showSearch value={taskType || undefined} placeholder={L("r3.tasks.filterTaskType")} options={(catalogQuery.data?.task_types || []).map((value) => ({ value, label: runtimeV3TaskTypeLabel(L, value) }))} onChange={(value) => setTaskType(value || "")} />
            <Select aria-label={L("r3.tasks.filterDelivery")} allowClear value={deliveryMode || undefined} placeholder={L("r3.tasks.filterDelivery")} options={deliveryModes.map((value) => ({ value, label: deliveryLabel(L, value) }))} onChange={(value) => setDeliveryMode(value || "")} />
            <Select aria-label={L("r3.tasks.filterContinuity")} allowClear value={continuityMode || undefined} placeholder={L("r3.tasks.filterContinuity")} options={continuityModes.map((value) => ({ value, label: L(`r3.professional.continuity.${value}`) }))} onChange={(value) => setContinuityMode(value || "")} />
          </div>
          {tasksQuery.isLoading ? <ProductLoadingPanel label={L("r3.state.loadingTitle")} /> : null}
          {tasksQuery.isError ? (
            <Alert
              type="error"
              showIcon
              message={L("r3.state.failedTitle")}
              description={userFacingErrorMessage(tasksQuery.error, L)}
              action={<Button size="small" onClick={() => void tasksQuery.refetch()}>{L("r3.common.retry")}</Button>}
            />
          ) : null}
          {!tasksQuery.isLoading && !tasksQuery.isError ? (
            tasks.length ? (
              <div className="r3-task-list" role="list">
                {tasks.map((run) => (
                  <ProductRunCard key={run.run_id} run={run} selected={run.run_id === selectedRunId} onSelect={selectRun} />
                ))}
              </div>
            ) : (
              <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={<span><strong>{L("r3.tasks.noTasks")}</strong><Text type="secondary">{L("r3.tasks.noTasksHint")}</Text></span>} />
            )
          ) : null}
          {total > PAGE_SIZE ? (
            <Pagination
              className="r3-task-pagination"
              size="small"
              current={page + 1}
              pageSize={PAGE_SIZE}
              total={total}
              showSizeChanger={false}
              onChange={(nextPage) => setPage(Math.max(0, nextPage - 1))}
            />
          ) : null}
        </section>

        <section className="r3-task-detail-column" ref={detailRef}>
          {!selectedTask ? (
            <ProductMessagePanel tone="info" title={L("r3.tasks.selectTitle")} description={L("r3.tasks.selectHint")} />
          ) : (
            <>
              <section className="panel r3-task-provenance">
                <div className="panel-head">
                  <div><p className="eyebrow">{L("r3.tasks.detailTitle")}</p><h2>{selectedTask.title || selectedTask.objective || selectedTask.run_id}</h2></div>
                  <Space wrap>
                    <Tag color={runtimeV3ToneColor(runtimeV3StatusTone(selectedTask.status))}>
                      {runtimeV3StatusLabel(L, selectedTask.status)}
                    </Tag>
                    {selectedTask.operation_id ? <Tag color="purple">{L("r3.professional.continuity.sustained")}</Tag> : null}
                    <Button icon={<FolderOpenOutlined />} onClick={openSource}>{L("r3.tasks.openSource")}</Button>
                  </Space>
                </div>
                <Paragraph className="r3-task-objective">{selectedTask.objective || L("r3.common.notAvailable")}</Paragraph>
                <div className="r3-task-chip-row">
                  <Tag color="blue">{runtimeV3TaskTypeLabel(L, selectedTask.task_type)}</Tag>
                  {selectedTask.preset_id ? <Tag>{presetLabel(L, selectedTask.preset_id)}</Tag> : null}
                  {selectedTask.source_kind ? <Tag>{sourceLabel(L, selectedTask.source_kind)}</Tag> : null}
                  {selectedTask.agent_role ? <Tag>{runtimeV3RoleLabel(L, selectedTask.agent_role)}</Tag> : null}
                </div>
                <div className="r3-task-highlight-grid">
                  <div className="r3-task-highlight">
                    <span>{L("r3.tasks.agentRole")}</span>
                    <strong>{selectedTask.agent_role ? runtimeV3RoleLabel(L, selectedTask.agent_role) : L("r3.common.notAvailable")}</strong>
                  </div>
                  <div className="r3-task-highlight">
                    <span>{L("r3.tasks.environment")}</span>
                    <strong>{runtimeV3EnvironmentProfileLabel(L, selectedTask.environment_profile || "")}</strong>
                  </div>
                  <div className="r3-task-highlight">
                    <span>{L("r3.tasks.deliveryMode")}</span>
                    <strong>{selectedTask.delivery_mode ? deliveryLabel(L, selectedTask.delivery_mode) : L("r3.common.notAvailable")}</strong>
                  </div>
                  <div className="r3-task-highlight">
                    <span>{L("r3.tasks.terminalReason")}</span>
                    <strong>{runtimeV3TerminalReasonLabel(L, selectedTask.terminal_reason)}</strong>
                  </div>
                </div>
                <div className="r3-task-evidence-strip">
                  <span>{L("r3.tasks.evidence")}: <strong>{formatCount(selectedTask.evidence_count)}</strong></span>
                  <span>{L("r3.tasks.findings")}: <strong>{formatCount(selectedTask.finding_count)}</strong></span>
                  <span>{L("r3.tasks.reports")}: <strong>{runtimeV3ReportStatusLabel(L, selectedTask.report_status)}</strong></span>
                  <span>{L("r3.tasks.updatedAt")}: <strong>{formatTimestamp(selectedTask.updated_at || "")}</strong></span>
                </div>
                <Collapse
                  ghost
                  className="r3-task-technical"
                  items={[{
                    key: "technical",
                    label: (
                      <span>
                        <strong>{L("r3.tasks.technicalTitle")}</strong>
                        <Text type="secondary"> · {L("r3.tasks.technicalHint")}</Text>
                      </span>
                    ),
                    children: (
                      <div className="r3-task-technical-grid">
                        <span>{L("r3.tasks.runId")}</span><Text code copyable={{ text: selectedTask.run_id }}>{selectedTask.run_id}</Text>
                        <span>{L("r3.tasks.workSession")}</span><Text code copyable={{ text: selectedTask.work_session_id }}>{selectedTask.work_session_id || L("r3.common.notAvailable")}</Text>
                        <span>{L("r3.tasks.workSessionVersion")}</span><strong>{selectedTask.work_session_version || L("r3.common.notAvailable")}</strong>
                        <span>{L("r3.tasks.adapter")}</span><strong>{selectedTask.adapter_id || L("r3.common.notAvailable")}</strong>
                        <span>{L("r3.tasks.operation")}</span><strong>{selectedTask.operation_id || L("r3.tasks.noOperation")}</strong>
                        <span>{L("r3.tasks.configSnapshot")}</span><Text code copyable={{ text: selectedTask.config_snapshot_id }}>{selectedTask.config_snapshot_id || L("r3.common.notAvailable")}</Text>
                        <span>{L("r3.tasks.scopeSnapshot")}</span><Text code copyable={{ text: selectedTask.scope_snapshot_id }}>{selectedTask.scope_snapshot_id || L("r3.common.notAvailable")}</Text>
                        <span>{L("r3.tasks.createdAt")}</span><strong>{formatTimestamp(selectedTask.created_at || "")}</strong>
                      </div>
                    ),
                  }]}
                />
              </section>

              {selectedTask.operation_id ? <SustainedOperationPanel operationId={selectedTask.operation_id} /> : null}
              <section className="panel r3-task-agent-tree">
                <div className="panel-head">
                  <div><p className="eyebrow">{L("r3.tasks.agentTreeTitle")}</p><h2>{L("r3.tasks.agentTreeTitle")}</h2></div>
                </div>
                <ProductAgentTree runId={selectedTask.run_id} />
              </section>

              <RuntimeV3RunPanel runId={selectedTask.run_id} />
            </>
          )}
        </section>
      </div>
    </div>
  );
}
