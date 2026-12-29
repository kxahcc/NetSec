import { FolderOpenOutlined } from "@ant-design/icons";
import { App as AntApp, Alert, Button, Space, Typography } from "antd";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";

import { api } from "../../api";
import { AssessmentAdmissionBanner } from "../../components/assessment-admission-banner";
import { ProductProjectContextBar } from "../../components/product-project-context-bar";
import { ProductLoadingPanel, ProductMessagePanel } from "../../components/product-state-panel";
import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import {
  clearProfessionalDraft,
  consumeSelectedWorkSession,
  readProfessionalDraft,
  writeProfessionalDraft,
  type ProfessionalDraft,
} from "../../product/handoff";
import { productApi } from "../../product/product-api";
import { productQueryKeys } from "../../product/product-query-keys";
import { useProductProjects } from "../../product/use-product-projects";
import type { WorkspaceId } from "../../product/workspaces";
import type {
  WorkSessionDeliveryContract,
  WorkSessionRecord,
  WorkSessionView,
} from "../../types/product-v3";
import type { RuntimeV3CatalogResponse, RuntimeV3RunViewModel } from "../../types/runtime-v3";
import { ProfessionalSessionList } from "./ProfessionalSessionList";
import { ProfessionalTaskForm, type ProfessionalTaskSubmission } from "./ProfessionalTaskForm";
import { ProfessionalNoProject } from "./ProfessionalNoProject";
import { ProfessionalPageHeader } from "./ProfessionalPageHeader";
import { ProfessionalTemplatePicker } from "./ProfessionalTemplatePicker";
import { ProfessionalTaskTracking } from "./ProfessionalTaskTracking";
import { professionalExecutionDefaults } from "./professional-run-overrides";

const { Text } = Typography;

export function ProfessionalModePage({
  currentProjectId,
  onSelectProject,
  onOpenWorkspace,
}: {
  currentProjectId: string;
  onSelectProject: (projectId: string) => void;
  onOpenWorkspace?: (workspace: WorkspaceId) => void;
}) {
  const { L, locale } = useI18n();
  const { message } = AntApp.useApp();
  const queryClient = useQueryClient();
  const projectsQuery = useProductProjects();
  const projects = projectsQuery.projects;
  const currentProject = projects.find((item) => item.project_id === currentProjectId) || null;
  const [selectedSessionId, setSelectedSessionId] = useState("");
  const [newTask, setNewTask] = useState(true);
  const [editing, setEditing] = useState(false);
  const [selectedRunId, setSelectedRunId] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState("");
  const [initialDraft, setInitialDraft] = useState<ProfessionalDraft | null>(null);
  const [draftRevision, setDraftRevision] = useState(0);

  useEffect(() => {
    const draft = readProfessionalDraft();
    if (!draft) return;
    setInitialDraft(draft);
    if (draft.projectId && draft.projectId !== currentProjectId) {
      onSelectProject(draft.projectId);
    }
    setNewTask(true);
    setEditing(false);
    // Restore the latest handoff once; the scoped draft remains available
    // while the operator switches projects or sessions.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    setInitialDraft(readProfessionalDraft({ projectId: currentProjectId }));
    setSelectedSessionId("");
    setSelectedRunId("");
    setNewTask(true);
    setEditing(false);
    setFormError("");
  }, [currentProjectId]);

  useEffect(() => {
    const remembered = consumeSelectedWorkSession("professional_task");
    if (!remembered) return;
    setSelectedSessionId(remembered);
    setNewTask(false);
    setEditing(false);
    setSelectedRunId("");
  }, []);

  const catalogQuery = useQuery({
    queryKey: ["runtime-v3-catalog", currentProjectId],
    queryFn: () => api.runtimeV3Catalog(currentProjectId) as Promise<RuntimeV3CatalogResponse>,
    enabled: Boolean(currentProjectId),
  });
  const resourceOptionsQuery = useQuery({
    queryKey: productQueryKeys.resourceOptions(currentProjectId),
    queryFn: () => productApi.resourceOptions(currentProjectId),
    enabled: Boolean(currentProjectId),
  });
  const sessionsQuery = useQuery({
    queryKey: productQueryKeys.workSessions(currentProjectId, "professional_task"),
    queryFn: () => productApi.listWorkSessions({ projectId: currentProjectId, kind: "professional_task" }),
    enabled: Boolean(currentProjectId),
    refetchInterval: 6000,
  });
  const sessions = useMemo(() => sessionsQuery.data?.work_sessions || [], [sessionsQuery.data]);
  const sessionQuery = useQuery({
    queryKey: productQueryKeys.workSession(selectedSessionId),
    queryFn: () => productApi.getWorkSession(selectedSessionId),
    enabled: Boolean(selectedSessionId),
    refetchInterval: 4000,
  });
  const sessionView: WorkSessionView | undefined = sessionQuery.data;
  const selectedSession = sessionView?.session
    || sessions.find((item) => item.work_session_id === selectedSessionId)
    || null;
  const runs = useMemo(
    () => [...(sessionView?.runs || [])].sort((left, right) => (
      (right.created_at || "").localeCompare(left.created_at || "")
    )),
    [sessionView?.runs],
  );
  const activeRunId = selectedRunId || runs[0]?.run_id || "";
  const runViewQuery = useQuery({
    queryKey: ["runtime-v3-run-view", activeRunId, locale],
    queryFn: () => api.runtimeV3Run(activeRunId, locale) as Promise<RuntimeV3RunViewModel>,
    enabled: Boolean(activeRunId),
    refetchInterval: (query) => {
      const status = query.state.data?.summary.status;
      return status && ["planned", "running", "paused"].includes(status) ? 2500 : false;
    },
  });
  const runView = runViewQuery.data || null;
  const activeRun = runs.find((run) => run.run_id === activeRunId) || null;

  const invalidateProject = async (sessionId = "") => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: productQueryKeys.workSessions(currentProjectId, "professional_task") }),
      queryClient.invalidateQueries({ queryKey: productQueryKeys.projects }),
      queryClient.invalidateQueries({ queryKey: productQueryKeys.readModel(currentProjectId) }),
      sessionId ? queryClient.invalidateQueries({ queryKey: productQueryKeys.workSession(sessionId) }) : Promise.resolve(),
      queryClient.invalidateQueries({ queryKey: ["runtime-v3-runs"] }),
      queryClient.invalidateQueries({ queryKey: ["product-v3", "tasks"] }),
    ]);
  };

  const startRun = async (sessionId: string, objective: string, title: string) => {
    const launched = await productApi.startWorkSessionRun(sessionId, {
      project_id: currentProjectId, objective, response_language: locale, title,
    });
    await invalidateProject(sessionId);
    setSelectedRunId(launched.run_id);
    return launched;
  };

  const launchFromSubmission = async (values: ProfessionalTaskSubmission) => {
    if (!currentProjectId) return;
    setSubmitting(true);
    setFormError("");
    const contract: WorkSessionDeliveryContract = {
      task_type: values.task_type,
      verification_mode: values.verification_mode,
      evaluator_required: values.verification_mode === "evaluator",
      adapter_id: values.adapter_id,
      preset_id: values.preset_id,
      target_context: values.target_context,
      continuity_mode: values.continuity_mode,
      environment_profile: values.environment_profile,
      capability_packs: values.capability_packs,
      task_package: values.task_package,
      metadata: {},
    };
    const metadata = {
      agent_role: values.agent_role, agent_profile_id: values.agent_profile_id, max_steps: values.max_steps,
      model_choice_id: values.model_choice_id, model_route: values.model_route, reasoning_effort: values.reasoning_effort,
      target: values.target, resource_scope_targets: values.resource_scope_targets,
    };
    const executionDefaults = professionalExecutionDefaults(values, selectedSession?.execution_defaults);
    let sessionId = editing ? selectedSessionId : "";
    try {
      if (editing && selectedSessionId) {
        await productApi.updateWorkSession(selectedSessionId, {
          title: values.title,
          objective: values.objective,
          delivery_contract: contract,
          metadata,
          execution_defaults: executionDefaults,
        });
      } else {
        const created = await productApi.createProjectWorkSession(currentProjectId, {
          kind: "professional_task",
          title: values.title,
          objective: values.objective,
          delivery_contract: contract,
          metadata,
          execution_defaults: executionDefaults,
        });
        sessionId = created.session.work_session_id;
      }
    } catch (error) {
      setFormError(userFacingErrorMessage(error, L));
      message.error(L(editing ? "r3.professional.updateFailed" : "r3.professional.createFailed"));
      setSubmitting(false);
      return;
    }
    setSelectedSessionId(sessionId);
    setNewTask(false);
    setEditing(false);
    clearProfessionalDraft({ projectId: currentProjectId });
    setInitialDraft(null);
    await invalidateProject(sessionId);
    try {
      await startRun(sessionId, values.objective, values.title);
      message.success(L("r3.professional.launched"));
    } catch (error) {
      setFormError(userFacingErrorMessage(error, L));
      message.error(L("r3.professional.launchFailed"));
    } finally {
      setSubmitting(false);
    }
  };

  const launchAnotherRun = async () => {
    if (!sessionView || submitting) return;
    setSubmitting(true);
    setFormError("");
    try {
      await startRun(sessionView.session.work_session_id, sessionView.session.objective, sessionView.session.title);
      message.success(L("r3.professional.launched"));
    } catch (error) {
      setFormError(userFacingErrorMessage(error, L));
      message.error(L("r3.professional.launchFailed"));
    } finally {
      setSubmitting(false);
    }
  };

  const startNewTask = () => {
    setNewTask(true);
    setEditing(false);
    setSelectedSessionId("");
    setSelectedRunId("");
    setFormError("");
    setInitialDraft(readProfessionalDraft({ projectId: currentProjectId }));
    setDraftRevision((value) => value + 1);
  };

  const applyTemplate = (draft: ProfessionalDraft) => {
    setInitialDraft(draft);
    setDraftRevision((value) => value + 1);
    writeProfessionalDraft(draft, { projectId: currentProjectId });
    setSelectedSessionId("");
    setNewTask(true);
    setEditing(false);
    setFormError("");
  };

  const startEditing = () => {
    if (!selectedSessionId) return;
    setNewTask(false);
    setEditing(true);
    setSelectedRunId("");
    setFormError("");
  };

  const selectSession = (session: WorkSessionRecord) => {
    setSelectedSessionId(session.work_session_id);
    setSelectedRunId("");
    setNewTask(false);
    setEditing(false);
    setFormError("");
  };

  if (!currentProjectId) {
    return (
      <ProfessionalNoProject
        projects={projects}
        onSelectProject={onSelectProject}
        onOpenWorkspace={onOpenWorkspace}
      />
    );
  }

  const showComposer = newTask || editing || !selectedSessionId;
  const formKey = `${currentProjectId}:${editing ? `${selectedSessionId}:${selectedSession?.current_version || 0}` : "new"}:${draftRevision}`;
  const catalogLoading = catalogQuery.isLoading || resourceOptionsQuery.isLoading;
  const catalogFailed = catalogQuery.isError || resourceOptionsQuery.isError || !catalogQuery.data || !resourceOptionsQuery.data;
  const catalogError = (catalogQuery.error || resourceOptionsQuery.error) as Error | null;
  const roots = currentProject?.config_snapshot.scope_snapshot.allowed_roots || [];

  return (
    <div className="span-12 r3-page r3-professional-page">
      <ProfessionalPageHeader
        projectTitle={currentProject?.title || currentProjectId}
        sessionCount={sessions.length}
        runCount={selectedSessionId && sessionView ? sessionView.runs.length : null}
        activeStatus={activeRun?.status || ""}
        refreshing={sessionsQuery.isFetching}
        onRefresh={() => { void sessionsQuery.refetch(); void sessionQuery.refetch(); }}
        onNewTask={startNewTask}
      />

      <ProductProjectContextBar
        projects={projects}
        currentProjectId={currentProjectId}
        onSelectProject={onSelectProject}
        onOpenProjects={() => onOpenWorkspace?.("projects")}
        loading={projectsQuery.isFetching}
      />
      <AssessmentAdmissionBanner projectId={currentProjectId} compact />

      <div className="span-12 r3-professional-layout">
        <ProfessionalSessionList
          sessions={sessions}
          activeSessionId={showComposer ? "" : selectedSessionId}
          loading={sessionsQuery.isLoading}
          error={sessionsQuery.isError ? (sessionsQuery.error as Error) : null}
          onRetry={() => void sessionsQuery.refetch()}
          onSelect={selectSession}
          onDeleted={(id) => { if (id === selectedSessionId) { setSelectedSessionId(""); setSelectedRunId(""); setNewTask(true); } }}
        />

        <section className="panel r3-professional-main">
          {showComposer ? (
            <>
              <div className="panel-head">
                <div>
                  <p className="eyebrow">{L(editing ? "r3.professional.editTask" : "r3.professional.newTask")}</p>
                  <h2>{L("r3.professional.taskTitle")}</h2>
                </div>
                <Space wrap>
                  <Text type="secondary">{currentProject?.title}</Text>
                  {editing ? <Button onClick={() => { setEditing(false); setNewTask(false); }}>{L("r3.common.cancel")}</Button> : null}
                  <Button icon={<FolderOpenOutlined />} onClick={() => onOpenWorkspace?.("project_tasks")}>{L("r3.common.openTasks")}</Button>
                </Space>
              </div>
              {catalogLoading ? <ProductLoadingPanel label={L("r3.state.loadingTitle")} /> : null}
              {catalogFailed && !catalogLoading ? (
                <ProductMessagePanel
                  tone="error"
                  title={L("r3.state.failedTitle")}
                  description={catalogError?.message || L("runtimeV3.composer.catalogUnavailable")}
                  action={<Button size="small" onClick={() => { void catalogQuery.refetch(); void resourceOptionsQuery.refetch(); }}>{L("r3.common.retry")}</Button>}
                />
              ) : null}
              {!catalogLoading && !catalogFailed && catalogQuery.data && resourceOptionsQuery.data ? (
                <>
                  {!editing ? (
                    <ProfessionalTemplatePicker
                      projectId={currentProjectId}
                      roots={roots}
                      onApply={applyTemplate}
                    />
                  ) : null}
                  <ProfessionalTaskForm
                  key={formKey}
                  projectId={currentProjectId}
                  catalog={catalogQuery.data}
                  resourceOptions={resourceOptionsQuery.data}
                  projectModelPolicy={currentProject?.config_snapshot.model_policy}
                  projectMemoryPolicy={currentProject?.config_snapshot.memory_policy}
                  initialDraft={initialDraft}
                  onDraftChange={editing ? undefined : (draft) => writeProfessionalDraft(draft, { projectId: currentProjectId })}
                  initialSession={editing ? selectedSession : null}
                  submitLabel={L(editing ? "r3.professional.updateAndLaunch" : "r3.professional.createOrLaunch")}
                  submitting={submitting}
                  error={formError}
                  onSubmit={launchFromSubmission}
                  />
                </>
              ) : null}
            </>
          ) : sessionQuery.isLoading ? (
            <ProductLoadingPanel label={L("r3.state.loadingTitle")} />
          ) : sessionQuery.isError || !sessionView ? (
            <Alert
              type="error"
              showIcon
              title={L("r3.state.failedTitle")}
              description={sessionQuery.isError
                ? userFacingErrorMessage(sessionQuery.error, L)
                : L("r3.tasks.runNotFound")}
              action={<Button size="small" onClick={() => void sessionQuery.refetch()}>{L("r3.common.retry")}</Button>}
            />
          ) : (
            <ProfessionalTaskTracking
              sessionView={sessionView}
              runs={runs}
              activeRunId={activeRunId}
              activeRun={activeRun}
              runView={runView}
              submitting={submitting}
              error={formError}
              runError={runViewQuery.isError ? userFacingErrorMessage(runViewQuery.error, L) : ""}
              onRetryRun={() => void runViewQuery.refetch()}
              onSelectRun={setSelectedRunId}
              onLaunchAnother={() => void launchAnotherRun()}
              onEdit={startEditing}
              onOpenTasks={() => onOpenWorkspace?.("project_tasks")}
            />
          )}
        </section>
      </div>
    </div>
  );
}
