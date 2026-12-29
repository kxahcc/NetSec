import { App as AntApp, Alert, Button } from "antd";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";

import { api } from "../../api";
import { AssessmentAdmissionBanner } from "../../components/assessment-admission-banner";
import { ProductProjectContextBar } from "../../components/product-project-context-bar";
import { ProductLoadingPanel, ProductMessagePanel } from "../../components/product-state-panel";
import { runtimeV3StatusLabel } from "../../components/runtime-v3-format";
import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import {
  consumeSelectedWorkSession,
  writeProfessionalDraft,
} from "../../product/handoff";
import { productApi } from "../../product/product-api";
import { productQueryKeys } from "../../product/product-query-keys";
import { useProductProjects } from "../../product/use-product-projects";
import type { WorkspaceId } from "../../product/workspaces";
import type { WorkSessionRecord, WorkSessionView } from "../../types/product-v3";
import type { RuntimeV3RunViewModel } from "../../types/runtime-v3";
import { AgentContextRail } from "./AgentContextRail";
import { AgentAuthorizationCard } from "./AgentAuthorizationCard";
import { AgentChatSessionList } from "./AgentChatSessionList";
import { AgentChatThread } from "./AgentChatThread";
import { AgentChatOverview } from "./AgentChatOverview";
import { AgentObjectiveComposer } from "./AgentObjectiveComposer";
import { AgentRunContextControls } from "./AgentRunContextControls";
import { AgentMissionDeck } from "./AgentMissionDeck";
import { PlanProposalInbox } from "./PlanProposalInbox";
import { useAgentChatDraft } from "./use-agent-chat-draft";
import { useAgentRunContext } from "./use-agent-run-context";
import { AgentQuickStartLauncher } from "../projects/AgentQuickStartLauncher";
import { invalidateAgentSession, startAgentRun } from "./agent-chat-launch";

export function AgentChatPage({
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
  const [objective, setObjective] = useState("");
  const [pendingSessionId, setPendingSessionId] = useState("");
  const [pendingObjective, setPendingObjective] = useState("");
  const [sending, setSending] = useState(false);
  const [startError, setStartError] = useState("");
  const [inspectedRunId, setInspectedRunId] = useState("");
  const autoSelectedProjectRef = useRef("");

  const sessionsQuery = useQuery({
    queryKey: productQueryKeys.workSessions(undefined, "agent_chat"),
    queryFn: () => productApi.listWorkSessions({ kind: "agent_chat" }),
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
  const sessionRecord = sessionView?.session || sessions.find((item) => item.work_session_id === selectedSessionId) || null;
  const sessionProjectId = sessionRecord?.project_id || "";
  const directRunAvailable = Boolean(selectedSessionId && currentProjectId && sessionProjectId === currentProjectId);
  const runs = useMemo(
    () => [...(sessionView?.runs || [])].sort((left, right) => {
      const leftTime = left.created_at || "";
      const rightTime = right.created_at || "";
      return leftTime.localeCompare(rightTime);
    }),
    [sessionView?.runs],
  );
  const latestRunId = runs.length ? runs[runs.length - 1].run_id : "";
  const activeRunId = inspectedRunId || latestRunId;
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
  const runContext = useAgentRunContext({ currentProject, currentSession: sessionRecord, onContextChanged: () => setStartError("") });

  useEffect(() => {
    setInspectedRunId("");
    setStartError("");
  }, [currentProjectId]);

  const persistAgentDraft = useAgentChatDraft({ currentProjectId, selectedSessionId, objective, setObjective,
    onRestore: (draft) => {
      autoSelectedProjectRef.current = currentProjectId || "__all__";
      setPendingObjective(draft.objective);
      setPendingSessionId(draft.workSessionId);
      if (draft.workSessionId) setSelectedSessionId(draft.workSessionId);
    },
  });

  useEffect(() => {
    if (sessionsQuery.isLoading) return;
    const projectKey = currentProjectId || "__all__";
    if (autoSelectedProjectRef.current === projectKey) return;
    autoSelectedProjectRef.current = projectKey;
    const remembered = consumeSelectedWorkSession("agent_chat");
    const rememberedSession = remembered
      ? sessions.find((item) => item.work_session_id === remembered)
      : null;
    if (rememberedSession) {
      if (rememberedSession.project_id && rememberedSession.project_id !== currentProjectId) {
        onSelectProject(rememberedSession.project_id);
      }
      setSelectedSessionId(rememberedSession.work_session_id);
      setInspectedRunId("");
      return;
    }
    const bound = currentProjectId
      ? sessions.find((item) => item.project_id === currentProjectId)
      : null;
    setSelectedSessionId(bound?.work_session_id || "");
    setInspectedRunId("");
  }, [currentProjectId, onSelectProject, sessions, sessionsQuery.isLoading]);

  useEffect(() => {
    if (!selectedSessionId || !sessionProjectId || !currentProjectId) return;
    if (sessionProjectId === currentProjectId) return;
    setSelectedSessionId("");
    setInspectedRunId("");
    if (pendingSessionId === selectedSessionId) {
      setPendingSessionId("");
      setPendingObjective("");
    }
  }, [currentProjectId, pendingSessionId, selectedSessionId, sessionProjectId]);

  const launchRun = async (sessionId: string, text: string) => {
    const launched = await startAgentRun({
      queryClient,
      projectId: currentProjectId,
      sessionId,
      text,
      locale,
      requestContext: runContext.requestContext,
      executionDefaults: runContext.overrideOnly ? undefined : runContext.executionDefaults,
    });
    setSelectedSessionId(sessionId);
    setInspectedRunId(launched.run_id);
    setPendingSessionId("");
    setPendingObjective("");
    setStartError("");
    message.success(L("r3.agent.runCreated"));
  };

  const submitGoal = async () => {
    const text = objective.trim();
    if (!text || sending) return;
    if (runContext.blocked) {
      setStartError(runContext.blockReason === "no_environment" ? L("r3.taskConfig.noEnvironment") : L("r3.agent.competitionAdapterRequired"));
      return;
    }
    setSending(true);
    setStartError("");
    try {
      if (directRunAvailable) {
        await launchRun(selectedSessionId, text);
        setObjective("");
        return;
      }
      let sessionId = selectedSessionId;
      if (!sessionId || (sessionProjectId && sessionProjectId !== currentProjectId)) {
        const created = await productApi.createWorkSession({
          kind: "agent_chat",
          title: text.slice(0, 80),
          objective: text,
          execution_defaults: runContext.overrideOnly ? undefined : runContext.executionDefaults,
        });
        sessionId = created.session.work_session_id;
        setSelectedSessionId(sessionId);
        await invalidateAgentSession(queryClient, currentProjectId, sessionId);
      }
      setPendingSessionId(sessionId);
      setPendingObjective(text);
      setObjective("");
    } catch (error) {
      setStartError(userFacingErrorMessage(error, L));
      message.error(
        directRunAvailable ? L("r3.agent.runStartFailed") : L("r3.agent.sessionCreateFailed"),
      );
    } finally {
      setSending(false);
    }
  };

  const confirmRun = async () => {
    const sessionId = pendingSessionId || selectedSessionId;
    if (!sessionId || !pendingObjective.trim() || !currentProjectId || sending) return;
    if (runContext.blocked) {
      setStartError(runContext.blockReason === "no_environment" ? L("r3.taskConfig.noEnvironment") : L("r3.agent.competitionAdapterRequired"));
      return;
    }
    setSending(true);
    setStartError("");
    try {
      await launchRun(sessionId, pendingObjective);
    } catch (error) {
      setStartError(userFacingErrorMessage(error, L));
      message.error(L("r3.agent.runStartFailed"));
    } finally {
      setSending(false);
    }
  };

  const openSession = (session: WorkSessionRecord) => {
    persistAgentDraft();
    setPendingSessionId("");
    setPendingObjective("");
    setStartError("");
    if (session.project_id && session.project_id !== currentProjectId) {
      autoSelectedProjectRef.current = session.project_id;
      onSelectProject(session.project_id);
    }
    setSelectedSessionId(session.work_session_id);
    setInspectedRunId("");
  };

  const switchProjectFromContext = (projectId: string) => {
    if (!projectId || projectId === currentProjectId) return;
    persistAgentDraft();
    setObjective("");
    setSelectedSessionId("");
    setPendingSessionId("");
    setPendingObjective("");
    setInspectedRunId("");
    setStartError("");
    onSelectProject(projectId);
  };

  const selectProjectForConfirmation = (projectId: string) => {
    autoSelectedProjectRef.current = projectId || "__all__";
    if (pendingSessionId) setSelectedSessionId(pendingSessionId);
    onSelectProject(projectId);
  };

  const openProjectsPreservingDraft = () => {
    if (pendingObjective) {
      persistAgentDraft(pendingSessionId, pendingObjective);
    }
    onOpenWorkspace?.("projects");
  };

  const handoffDraft = () => {
    const text = (pendingObjective || objective).trim();
    if (!text) return;
    writeProfessionalDraft(
      { projectId: currentProjectId, objective: text },
      { projectId: currentProjectId, sessionId: "__new__" },
    );
    onOpenWorkspace?.("professional");
  };

  const latestAgentMessage = runView
    ? runView.observations.slice(-1)[0]?.summary
      || runView.actions.slice(-1)[0]?.summary
      || L("r3.common.notAvailable")
    : "";

  const showMissionDeck = !pendingObjective && !startError && !runs.length && !sessionQuery.isLoading;

  return (
    <div className="span-12 r3-page r3-agent-page">
      <AgentChatOverview
        projectTitle={currentProject?.title || L("r3.common.noProject")}
        sessionCount={sessions.length}
        runCount={runs.length}
        latestRunStatus={latestRunId
          ? runtimeV3StatusLabel(L, runView?.summary.status || "planned")
          : L("r3.agent.notStarted")}
        onNewSession={() => {
          persistAgentDraft();
          setSelectedSessionId("");
          setInspectedRunId("");
          setObjective("");
          setPendingSessionId("");
          setPendingObjective("");
          setStartError("");
        }}
        onOpenTasks={() => onOpenWorkspace?.("project_tasks")}
      />

      <ProductProjectContextBar
        projects={projects}
        currentProjectId={currentProjectId}
        onSelectProject={switchProjectFromContext}
        onOpenProjects={openProjectsPreservingDraft}
        loading={projectsQuery.isFetching}
      />
      {currentProjectId ? <AssessmentAdmissionBanner projectId={currentProjectId} compact /> : null}

      {sessionsQuery.isLoading ? <ProductLoadingPanel label={L("r3.state.loadingTitle")} /> : null}
      {sessionsQuery.isError ? (
        <ProductMessagePanel
          tone="error"
          title={L("r3.state.failedTitle")}
          description={userFacingErrorMessage(sessionsQuery.error, L)}
          action={<Button size="small" onClick={() => void sessionsQuery.refetch()}>{L("r3.common.retry")}</Button>}
        />
      ) : null}

      {!sessionsQuery.isLoading && !sessionsQuery.isError && showMissionDeck ? (
        <>
          <AgentMissionDeck
            currentProject={currentProject}
            currentProjectId={currentProjectId}
            selectedSessionId={selectedSessionId}
            objective={objective}
            sending={sending}
            onObjectiveChange={setObjective}
            onSubmit={() => void submitGoal()}
            onOpenTasks={() => onOpenWorkspace?.("project_tasks")}
            runContext={runContext.viewProps}
          />
          {sessions.length ? (
            <div className="span-12 g54p-agent-sessions-shelf">
              <AgentChatSessionList
                sessions={sessions}
                projects={projects}
                selectedSessionId={selectedSessionId}
                onSelect={openSession}
                onDeleted={(id) => { if (id === selectedSessionId) { setSelectedSessionId(""); setInspectedRunId(""); } }}
              />
            </div>
          ) : null}
        </>
      ) : null}

      {!sessionsQuery.isLoading && !sessionsQuery.isError && !showMissionDeck ? (
        <div className="span-12 r3-agent-layout">
          <AgentChatSessionList
            sessions={sessions}
            projects={projects}
            selectedSessionId={selectedSessionId}
            onSelect={openSession}
            onDeleted={(id) => { if (id === selectedSessionId) { setSelectedSessionId(""); setInspectedRunId(""); } }}
          />

          <AgentChatThread
            sessionView={sessionView}
            loading={sessionQuery.isLoading}
            error={(sessionQuery.error || runViewQuery.error) as Error | null}
            onRetry={() => { void sessionQuery.refetch(); if (activeRunId) void runViewQuery.refetch(); }}
            runs={runs}
            activeRunId={activeRunId}
            runView={runView}
            latestAgentMessage={latestAgentMessage}
            projectTitle={currentProject?.title || ""}
            onSelectRun={setInspectedRunId}
            onOpenTasks={() => onOpenWorkspace?.("project_tasks")}
            showWelcome={!pendingObjective && !startError}
          >
            {pendingObjective ? (
              <AgentAuthorizationCard
                objective={pendingObjective}
                currentProject={currentProject}
                currentProjectId={currentProjectId}
                projects={projects}
                sending={sending}
                onConfirm={() => void confirmRun()}
                onSelectProject={selectProjectForConfirmation}
                onOpenProjects={openProjectsPreservingDraft}
                onHandoff={handoffDraft}
                onCancel={() => {
                  setObjective(pendingObjective);
                  setPendingObjective("");
                  setPendingSessionId("");
                }}
                runContext={runContext.viewProps}
              />
            ) : null}

            {startError ? <Alert type="error" showIcon title={L("r3.agent.runStartFailed")} description={startError} /> : null}

            {currentProject && !pendingObjective && !objective.trim() && !runs.length ? (
              <AgentQuickStartLauncher
                project={currentProject}
                onLaunched={() => onOpenWorkspace?.("project_tasks")}
              />
            ) : null}

            {currentProjectId ? <PlanProposalInbox projectId={currentProjectId} workSessionId={selectedSessionId} /> : null}

            {!pendingObjective ? (
              <AgentRunContextControls {...runContext.viewProps} />
            ) : null}

            <AgentObjectiveComposer
              objective={objective}
              onObjectiveChange={setObjective}
              sending={sending}
              onSubmit={() => void submitGoal()}
              submitDisabled={runContext.blocked}
            />
          </AgentChatThread>
          <AgentContextRail runView={runView} activeRunId={activeRunId} />
        </div>
      ) : null}
    </div>
  );
}
