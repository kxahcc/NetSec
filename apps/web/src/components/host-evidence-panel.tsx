import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { useState } from "react";
import { CloseCircleOutlined, EyeOutlined, FileTextOutlined, ReloadOutlined, SettingOutlined } from "@ant-design/icons";
import { Button, Input, Select, Space, Tooltip } from "antd";

import { Badge, Empty, Panel } from "./ui";
import { AdvancedSection } from "./product-workspace";
import { useI18n } from "../i18n";
import { compact, runtimeTaskTone } from "../ui-format";
import { toolLabel } from "./agent-conversation-labels";
import type { HostEvidencePanelProps } from "./host-evidence-types";
import {
  artifactKindLabel,
  checkpointDisplayLabel,
  controlActionLabel,
  evidenceTypeLabel,
  hostEventLabel,
  hostFailureSummary,
  hostGateLabel,
  hostNextActionHint,
  hostNextActionSummary,
  hostNextActionTitle,
  hostLatestProgressLabel,
  hostPhaseLabel,
  hostStepLabel,
  hostStatusLabel,
  reasoningPatternLabel,
  stageLabel,
  streamLabel,
} from "./host-evidence-presentation";

export function HostEvidencePanel(props: HostEvidencePanelProps) {
  const { locale, L } = useI18n();
  const [handoffOpen, setHandoffOpen] = useState(false);
  const {
    hostModelReady,
    runAgentTask,
    selectedSkillRefs,
    selectedHostRun,
    hostRunTargetLabel,
    recoveryNotice,
    hostStageState,
    lastHostStageMaterialize,
    lastRuntimeTaskExecutionEnvelope,
    lastHostStageRun,
    loadRuntimeTaskExecutionEnvelope,
    currentEngagementId,
    loadHostRunRecovery,
    selectedHostActionGateIds,
    pendingRepairCount,
    handoffPreview,
    hostRuns,
    selectedHostRunId,
    cancelHostRun,
    TERMINAL_HOST_RUN_STATUSES,
    evidenceCounts,
    evidenceRefs,
    targetLabel,
    hostEvidenceSyncs,
    selectedHostEvidenceSyncRecord,
    latestHostEvidenceSync,
    selectedHostEvidenceSyncId,
    setSelectedHostEvidenceSyncId,
    selectedHostEvidenceSyncDetail,
    hostEvidenceArtifactSearch,
    setHostEvidenceArtifactSearch,
    hostEvidenceArtifactScope,
    setHostEvidenceArtifactScope,
    selectedHostEvidenceArtifacts,
    selectedHostEvidenceArtifactCounts,
    selectedHostEvidenceArtifactRefs,
    selectedHostEvidenceRecovery,
    hostEvidenceSyncsForSelectedRun,
    selectedHostEvidenceSync,
    runAction,
    stringArrayValue,
    objectArrayValue,
    onOpenCockpit,
    onOpenSettings,
    onOpenReports,
    onRetryFromAssets,
  } = props;

  const numberValue = (value: unknown, fallback = 0): number => {
    if (typeof value === "number" && Number.isFinite(value)) return value;
    if (typeof value === "string" && value.trim()) {
      const parsed = Number.parseInt(value, 10);
      return Number.isFinite(parsed) ? parsed : fallback;
    }
    return fallback;
  };

  const stageMetrics = hostStageState?.state?.metrics || {};
  const selectedRunStatus = selectedHostRun?.status ? hostStatusLabel(selectedHostRun.status, L) : L("generated.notSelected");
  const selectedRunPhase = hostStageState?.state?.phase ? hostPhaseLabel(hostStageState.state.phase, L) : L("generated.pendingLoad");
  const selectedRunTarget = selectedHostRun ? hostRunTargetLabel(selectedHostRun) : recoveryNotice;
  const pendingGateIds = hostStageState?.state?.pending_gate_ids || [];
  const allPendingGateIds = Array.from(new Set([...pendingGateIds, ...selectedHostActionGateIds]));
  const currentNextAction = hostNextActionSummary(
    hostStageState?.state?.next_action || "",
    hostStageState?.state?.phase || "",
    L,
  );
  const proofLoopTasks = hostStageState?.node_tasks || [];
  const hasPendingGate = allPendingGateIds.length > 0;
  const materializeForSelected = Boolean(selectedHostRun && lastHostStageMaterialize?.run_id === selectedHostRun.run_id);
  const envelopeForSelected = Boolean(selectedHostRun && lastRuntimeTaskExecutionEnvelope?.host_run_id === selectedHostRun.run_id);
  const stageRunForSelected = Boolean(selectedHostRun && lastHostStageRun?.run_id === selectedHostRun.run_id);
  const hostActionTitle = pendingRepairCount > 0
    ? L("generated.reviewBlockerAndRepair")
    : hostNextActionTitle(
        {
          selectedHostRun,
          hostStageState,
          hostModelReady,
          hasPendingGate,
          proofLoopTasks,
        },
        L,
      );
  const hostActionHint = pendingRepairCount > 0
    ? L("agent.repair.collectTargetEvidence")
    : hostNextActionHint(
        {
          selectedHostRun,
          hostStageState,
          hostModelReady,
          hasPendingGate,
          currentNextAction,
          proofLoopTasks,
        },
        L,
      );

  return (
        <Panel title={L("generated.hostPentestConsole")} eyebrow={L("generated.stage2")} span="span-12">
          {!hostModelReady && (
            <div className="warning-box">
              {L("generated.theHostPentestAgentModelProfileIsNotConfiguredPreparedRunsRemain")}
            </div>
          )}

          <div className="host-run-hero">
            <div className="host-run-main">
              <div className="host-run-title">
                <span>{L("generated.currentTarget")}</span>
                <strong>{selectedRunTarget}</strong>
              </div>
              <div className="host-run-status-row">
                <Badge tone={selectedHostRun?.status === "running" ? "ok" : selectedHostRun?.status === "failed" ? "bad" : selectedHostRun ? "neutral" : "warn"}>
                  {selectedRunStatus}
                </Badge>
                <Badge tone={hostStageState?.state?.status === "blocked" || hasPendingGate ? "warn" : hostStageState?.state?.status === "running" ? "ok" : "neutral"}>
                  {selectedRunPhase}
                </Badge>
                {selectedSkillRefs.length > 0 ? <Badge tone="ready">{selectedSkillRefs.length} Skills</Badge> : null}
              </div>
            </div>
            <div className="host-next-card">
              <span>{L("generated.next")}</span>
              <strong>{hostActionTitle}</strong>
              <p>{hostActionHint}</p>
            </div>
          </div>

          {runAgentTask ? (
            <div
              style={{
                display: "flex",
                flexWrap: "wrap",
                gap: 8,
                alignItems: "center",
                padding: "8px 10px",
                borderRadius: 8,
                background: "var(--ant-color-bg-container, #ffffff)",
                color: "var(--ant-color-text, rgba(0,0,0,0.88))",
                border: "1px solid var(--ant-color-border-secondary, #f0f0f0)",
                marginBottom: 10,
                fontSize: 12,
              }}
            >
              <strong style={{ marginRight: 4 }}>{L("generated.runAgentLabel")}</strong>
              <Badge tone={runtimeTaskTone(runAgentTask.status)}>
                {hostStatusLabel(runAgentTask.status, L)}
              </Badge>
              <span>
                {L("ui.currentNode")}:
                {hostPhaseLabel(String(runAgentTask.metadata?.host_stage_node || runAgentTask.phase), L)}
              </span>
              <span>
                {L("ui.leaseStatus")}: {runAgentTask.lease ? hostStatusLabel(runAgentTask.lease.status, L) : L("ui.none")}
              </span>
              <span>
                {L("ui.heartbeat")}: {runAgentTask.lease?.heartbeat_count ?? 0}
              </span>
              <span>
                {L("ui.turns")}: {String(runAgentTask.metadata?.total_turns_consumed ?? 0)}
              </span>
              <span>
                {L("generated.evidence.fe46ceba")}：{runAgentTask.evidence_refs.length}
              </span>
              {runAgentTask.next_action ? (
                <span style={{ color: "var(--text-secondary, #9aa4b2)", maxWidth: 420, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                  {hostNextActionSummary(
                    runAgentTask.next_action,
                    String(runAgentTask.metadata?.host_stage_node || runAgentTask.phase || ""),
                    L,
                  )}
                </span>
              ) : null}
            </div>
          ) : null}

          {selectedHostRun ? (
            <div className="host-proof-console">
              {selectedHostRun.status === "failed" ? (
                <div className="host-run-failure" role="alert">
                  <div>
                    <strong>{L("generated.hostAgentRunFailed")}</strong>
                    <p>{hostFailureSummary(selectedHostRun.last_message, L)}</p>
                    <small>{L("generated.reviewTheFailureSummaryAndRecoveryGuidanceResumeFromACheckpointWhen")}</small>
                    {selectedHostRun.last_message ? (
                      <AdvancedSection title={L("generated.technicalDetail")} className="host-failure-detail compact-advanced">
                        <code>{selectedHostRun.last_message}</code>
                      </AdvancedSection>
                    ) : null}
                  </div>
                  <Space className="button-row host-failure-actions" wrap>
                    <Button type="primary" icon={<SettingOutlined />} onClick={onOpenSettings}>
                      {L("generated.reviewModelSettings")}
                    </Button>
                    <Button onClick={onRetryFromAssets}>
                      {L("generated.createANewRun")}
                    </Button>
                    <Button icon={<FileTextOutlined />} onClick={onOpenReports}>
                      {L("generated.viewFailureReport")}
                    </Button>
                  </Space>
                </div>
              ) : null}
              {pendingRepairCount > 0 ? (
                <div className="host-gate-callout">
                  <div>
                    <strong>{L("agent.repair.hostEvidenceReview")}</strong>
                    <p>{L("agent.repair.collectTargetEvidence")}</p>
                  </div>
                  <Button type="primary" onClick={() => onOpenCockpit?.()}>
                    {L("generated.reviewInAgentChat")}
                  </Button>
                </div>
              ) : hasPendingGate ? (
                <div className="host-gate-callout">
                  <div>
                    <strong>{L("generated.hostAgentIsWaitingForYourApproval")}</strong>
                    <p>{allPendingGateIds.map((gateId: string) => hostGateLabel(gateId, L)).join(" / ")}</p>
                  </div>
                  <Button type="primary" onClick={() => onOpenCockpit?.()}>
                    {L("generated.reviewInAgentChat")}
                  </Button>
                </div>
              ) : selectedHostRun.status !== "failed" ? (
                <div className="host-gate-ready">
                  <strong>{L("generated.noOperatorApprovalRequiredNow")}</strong>
                  <span>{L("generated.theAgentCanContinueThisProofLoopHumanGateWillAppearHere")}</span>
                </div>
              ) : null}

              {hostStageState ? (
                <>
                  <div className="summary-strip host-summary-strip">
                    <span>{hostStageState.graph.nodes.length} {L("generated.stageNodes")}</span>
                    <span>{hostStageState.state.evidence_refs.length} {L("generated.evidence.fe46ceba")}</span>
                    <span>{hostStageState.state.skill_refs.length} Skills</span>
                    <span>{hostStageState.state.knowledge_refs.length} Knowledge</span>
                    <span>{numberValue(stageMetrics.tool_loop_turn_count)} {L("generated.toolObservations")}</span>
                    <span>{hostStageState.state.checkpoint_refs.length} {L("generated.checkpoint")}</span>
                  </div>

                  {pendingGateIds.length ? (
                    <p className="muted">
                      {L("generated.pendingGates.677ebd83")}
                      {pendingGateIds.map((gateId: string) => hostGateLabel(gateId, L)).join(" / ")}
                    </p>
                  ) : null}

                  {(() => {
                    const NODE_ORDER = [
                      "host_context_bootstrap",
                      "web_attack_channel_review",
                      "web_existence_validation",
                      "web_access_validation",
                      "l1_service_recheck",
                      "l2_hypothesis_generation",
                      "l3_safe_validation",
                      "poc_strategy_selection",
                      "host_high_risk_gate",
                      "command_primitive_verification",
                      "l4_control_validation",
                      "l5_impact_validation",
                      "host_evidence_judge",
                      "host_repair_reflection",
                      "host_checkpoint_resume",
                      "host_report_recovery",
                    ];
                    const webNodes = new Set([
                      "web_attack_channel_review",
                      "web_existence_validation",
                      "web_access_validation",
                    ]);
                    const hostNodes = new Set([
                      "l1_service_recheck",
                      "l2_hypothesis_generation",
                      "l3_safe_validation",
                      "poc_strategy_selection",
                      "host_high_risk_gate",
                      "command_primitive_verification",
                      "l4_control_validation",
                      "l5_impact_validation",
                    ]);
                    if (!proofLoopTasks.length) {
                      return <Empty>{L("generated.hostProofLoopTasksAreNotMaterializedYet")}</Empty>;
                    }
                    const orderIndex = (nodeId: string) => {
                      const index = NODE_ORDER.indexOf(String(nodeId || "").toLowerCase());
                      return index < 0 ? NODE_ORDER.length : index;
                    };
                    const orderedTasks = [...proofLoopTasks].sort(
                      (a: any, b: any) => orderIndex(a.node_id) - orderIndex(b.node_id),
                    );
                    const branchLabel = (nodeId: string) => {
                      const normalized = String(nodeId || "").toLowerCase();
                      if (normalized === "host_context_bootstrap") return L("generated.commonStart");
                      if (webNodes.has(normalized)) return L("generated.webBranchColumn");
                      if (hostNodes.has(normalized)) return L("generated.hostBranchColumn");
                      return L("generated.mergeMainline");
                    };
                    const rowTone = (status: string) => {
                      const normalized = String(status || "").toLowerCase();
                      if (["completed", "succeeded"].includes(normalized)) return "done";
                      if (["running", "waiting_worker"].includes(normalized)) return "running";
                      if (normalized === "waiting_user") return "gate";
                      if (["blocked", "deferred", "failed"].includes(normalized)) return "warn";
                      if (["cancelled", "interrupted", "planned", "ready"].includes(normalized)) return "muted";
                      return "planned";
                    };
                    return (
                      <div className="host-proof-timeline">
                        {orderedTasks.map((task: any) => {
                          const normalizedStatus = String(task.status || "").toLowerCase();
                          // The platform decides whether a human is needed
                          // (`task.needs_operator`); the console only renders it.
                          // Falling back to the status keeps a stale backend from
                          // hiding a real gate.
                          const taskNeedsGate =
                            typeof task.needs_operator === "boolean"
                              ? task.needs_operator
                              : normalizedStatus === "waiting_user";
                          const taskHasExecution = !["ready", "planned"].includes(normalizedStatus);
                          const evidenceCount = Array.isArray(task.evidence_refs)
                            ? task.evidence_refs.length
                            : Number(task.evidence_ref_count || 0);
                          return (
                            <div className={`host-proof-timeline-row tone-${rowTone(normalizedStatus)}`} key={task.task_id}>
                              <div className="host-proof-timeline-head">
                                <span className="host-proof-timeline-dot" />
                                <strong>{hostPhaseLabel(task.node_id, L)}</strong>
                                <Badge tone={runtimeTaskTone(normalizedStatus)}>{hostStatusLabel(normalizedStatus, L)}</Badge>
                                <span className="host-proof-timeline-branch">{branchLabel(task.node_id)}</span>
                              </div>
                              <p className="host-proof-timeline-next">
                                {taskNeedsGate
                                  ? L("generated.needsOperatorApproval") +
                                    (task.operator_action ? `${task.operator_action} ` : "")
                                  : ""}
                                {hostNextActionSummary(task.next_action, task.node_id, L)}
                              </p>
                              <div className="host-proof-timeline-meta">
                                <span>{L("generated.tools.d0cfd990")} {task.tool_intent_count}</span>
                                <span>{L("generated.resources")} {task.resource_read_intent_count}</span>
                                <span>{L("generated.evidence.fe46ceba")} {evidenceCount}</span>
                                {(task.reasoning_patterns || [])
                                  .map((pattern: string) => ({
                                    pattern,
                                    label: reasoningPatternLabel(pattern, L),
                                  }))
                                  .filter(({ pattern, label }: { pattern: string; label: string }) => Boolean(label) && label !== pattern)
                                  .slice(0, 2)
                                  .map(({ label }: { label: string }, index: number) => (
                                    <span key={`${task.task_id}-pattern-${index}`}>{label}</span>
                                  ))}
                              </div>
                              <Button
                                size="small"
                                icon={<EyeOutlined />}
                                disabled={!taskHasExecution}
                                title={taskHasExecution ? undefined : L("generated.notExecutedYet")}
                                onClick={() =>
                                  runAction(
                                    () => loadRuntimeTaskExecutionEnvelope(task.task_id),
                                    L("generated.loadHostAgentExecutionSummaryFailed"),
                                  )
                                }
                              >
                                {taskHasExecution ? L("generated.viewSummary") : L("generated.notExecutedYet")}
                              </Button>
                            </div>
                          );
                        })}
                      </div>
                    );
                  })()}
                </>
              ) : (
                <Empty>{L("generated.selectAHostRunToLoadItsFrameworkStageState")}</Empty>
              )}

              <Space className="button-row host-control-row" wrap>
                <Button icon={<ReloadOutlined />} onClick={() => runAction(() => loadHostRunRecovery(currentEngagementId, selectedHostRun.run_id), L("generated.loadHostStageFailed"))}>
                  {L("generated.reloadStage")}
                </Button>
                {!hasPendingGate && !TERMINAL_HOST_RUN_STATUSES.has(selectedHostRun.status) ? (
                  <Button type="primary" onClick={onOpenCockpit}>{L("generated.openAgentConversation")}</Button>
                ) : null}
              </Space>

              <AdvancedSection
                title={L("generated.advancedExecutionDetails")}
                className="compact-advanced host-runtime-detail"
                bodyClassName="host-runtime-advanced-grid"
              >
                  {materializeForSelected && lastHostStageMaterialize ? (
                    <div className="worker-report">
                      <strong>{L("generated.latestMaterialization")}</strong>
                      <p className="muted">
                        {lastHostStageMaterialize.created_task_ids.length} {L("generated.created")} /{" "}
                        {lastHostStageMaterialize.reused_task_ids.length} {L("generated.reused")}
                      </p>
                      {lastHostStageMaterialize.host_stage_context_file ? (
                        <p className="muted">{L("generated.contextFile")} {compact(lastHostStageMaterialize.host_stage_context_file, 90)}</p>
                      ) : null}
                    </div>
                  ) : null}
                  {envelopeForSelected && lastRuntimeTaskExecutionEnvelope ? (
                    <div className="worker-report">
                      {(() => {
                        const envelope = lastRuntimeTaskExecutionEnvelope.execution_envelope;
                        const patterns = stringArrayValue(envelope.reasoning_patterns, 5);
                        const toolIntents = objectArrayValue(envelope.tool_intents, 6);
                        const resourceReads = objectArrayValue(envelope.resource_read_plan, 4);
                        const criteria = stringArrayValue(envelope.success_criteria, 3);
                        const requirements = stringArrayValue(envelope.evidence_requirements, 3);
                        return (
                          <>
                            <div className="worker-report-head">
                              <strong>{L("generated.agentExecutionSummary")}</strong>
                              <Badge tone="neutral">{hostPhaseLabel(String(envelope.node_id || "node"), L)}</Badge>
                            </div>
                            <p className="muted">
                              {patterns.map((pattern: string) => reasoningPatternLabel(pattern, L)).join(" + ") || L("generated.planned.ce62d42c")} · {L("generated.tools.d0cfd990")}{" "}
                              {toolIntents.length} · {L("generated.resources")} {resourceReads.length}
                            </p>
                            {toolIntents.length ? (
                              <p className="muted">
                                {L("generated.toolPlan")}:{" "}
                                {toolIntents
                                  .map((tool: any) => `${toolLabel(String(tool.tool_id || "-"), L)}${Boolean(tool.requires_human_gate) ? ` ${L("generated.gate")}` : ""}`)
                                  .join(", ")}
                              </p>
                            ) : null}
                            {resourceReads.length ? (
                              <p className="muted">
                                {L("generated.resourceReads")}:{" "}
                                {resourceReads.map((resource: any) => `${String(resource.mode || "head")}:${compact(resource.uri, 48)}`).join(", ")}
                              </p>
                            ) : null}
                            {criteria.length ? <p className="muted">{L("generated.successCriteria")}: {criteria.map((item: any) => compact(item, 120)).join(" · ")}</p> : null}
                            {requirements.length ? (
                              <p className="muted">{L("generated.evidenceRequirements")}: {requirements.map((item: any) => compact(item, 120)).join(" · ")}</p>
                            ) : null}
                          </>
                        );
                      })()}
                    </div>
                  ) : null}
                  {stageRunForSelected && lastHostStageRun ? (
                    <div className="worker-report">
                      <div className="worker-report-head">
                        <strong>{L("generated.latestStageRun")}</strong>
                        <Badge tone={lastHostStageRun.status === "completed" || lastHostStageRun.status === "waiting_worker" ? "ok" : lastHostStageRun.status === "failed" ? "bad" : "warn"}>
                          {hostStatusLabel(lastHostStageRun.status, L)}
                        </Badge>
                      </div>
                      <p className="muted">
                        {lastHostStageRun.node_executions.length} {L("generated.nodeSExecuted")}
                        {typeof lastHostStageRun.metrics.entrypoint === "string"
                          ? ` · ${L("generated.entry")} ${hostPhaseLabel(lastHostStageRun.metrics.entrypoint, L)}`
                          : ""}
                      </p>
                      {lastHostStageRun.node_executions.slice(0, 5).map((execution: any) => (
                        <div className="compact-list-item" key={`${execution.node_id}:${execution.task_id || execution.status}`}>
                          <p className="muted">
                            {hostPhaseLabel(execution.node_id, L)}: {hostStatusLabel(execution.status, L)} · {compact(execution.summary, 180)}
                          </p>
                          <p className="muted">
                            Agent {execution.reasoning_patterns.slice(0, 3).map((pattern: string) => reasoningPatternLabel(pattern, L)).join(" + ") || L("generated.planned.ce62d42c")} ·{" "}
                            {L("generated.tools.d0cfd990")} {execution.tool_intent_count} · {L("generated.resources")} {execution.resource_read_intent_count}
                            {execution.reflection_required ? ` · ${L("generated.reflection.78a7b36d")}` : ""}
                            {execution.judge_required ? ` · ${L("generated.judge")}` : ""}
                          </p>
                        </div>
                      ))}
                      {lastHostStageRun.notes.length ? <p className="muted">{compact(lastHostStageRun.notes.join(" "), 220)}</p> : null}
                    </div>
                  ) : null}
                  {!materializeForSelected && !envelopeForSelected && !stageRunForSelected ? (
                    proofLoopTasks.some(
                      (task: any) => !["planned", "ready"].includes(String(task.status || "").toLowerCase()),
                    ) ? (
                      <div className="worker-report">
                        <div className="worker-report-head">
                          <strong>{L("generated.agentExecutionSummary")}</strong>
                          <Badge tone="ok">{L("generated.nodeSExecuted")}</Badge>
                        </div>
                        {proofLoopTasks
                          .filter((task: any) => !["planned", "ready"].includes(String(task.status || "").toLowerCase()))
                          .slice(0, 6)
                          .map((task: any) => (
                            <div className="compact-list-item" key={String(task.task_id || task.node_id)}>
                              <p className="muted">
                                {hostPhaseLabel(task.node_id, L)}: {hostStatusLabel(task.status, L)} ·{" "}
                                {compact(hostNextActionSummary(task.next_action, task.node_id, L), 160)}
                              </p>
                              <p className="muted">
                                {L("generated.tools.d0cfd990")} {task.tool_intent_count || 0} · {L("generated.resources")}{" "}
                                {task.resource_read_intent_count || 0} · {L("generated.evidence.fe46ceba")}{" "}
                                {Array.isArray(task.evidence_refs) ? task.evidence_refs.length : 0}
                              </p>
                            </div>
                          ))}
                      </div>
                    ) : (
                      <Empty>{L("generated.noAdvancedExecutionDetailYet")}</Empty>
                    )
                  ) : null}
              </AdvancedSection>
            </div>
          ) : (
            <Empty>{recoveryNotice}</Empty>
          )}
          {handoffPreview || selectedHostRun?.handoff ? (
            <AdvancedSection
              title={L("generated.viewHostHandoffSummary")}
              className="compact-advanced"
              activeKey={handoffOpen ? ["content"] : []}
              onActiveKeyChange={(keys) => setHandoffOpen(keys.includes("content"))}
            >
              <div className="handoff-summary-view markdown-body">
                <ReactMarkdown remarkPlugins={[remarkGfm]}>
                  {handoffPreview ||
                    (() => {
                      const handoff = selectedHostRun?.handoff as
                        | (Record<string, unknown> & {
                            target?: Record<string, unknown>;
                            scope_snapshot?: { allowed_roots?: string[]; risk_mode?: string };
                            hypotheses?: Array<Record<string, unknown>>;
                            skill_refs?: string[];
                            evidence_refs?: unknown[];
                          })
                        | undefined;
                      if (!handoff) return "";
                      const target = handoff.target || {};
                      const scope = handoff.scope_snapshot || {};
                      const hyps = Array.isArray(handoff.hypotheses) ? handoff.hypotheses : [];
                      const lines = [
                        "## " + L("generated.viewHostHandoffSummary"),
                        "- " + "目标" + ": " + String(target.url || target.host || target.ip || "-"),
                        "- " + "授权范围" + ": " + ((scope.allowed_roots || []).join(", ") || "-"),
                        "- " + "风险模式" + ": " + String(scope.risk_mode || "-"),
                        "- " + "候选通道" + ": " + String(hyps.length),
                        ...hyps.slice(0, 8).map((item: Record<string, unknown>) => `  - ${String(item.title || item.finding_id || "")}`),
                        "- " + "Skills" + ": " + ((handoff.skill_refs || []).join(", ") || "-"),
                        "- " + "证据引用" + ": " + String(Array.isArray(handoff.evidence_refs) ? handoff.evidence_refs.length : "-"),
                      ];
                      return lines.join("\n");
                    })()}
                </ReactMarkdown>
              </div>
            </AdvancedSection>
          ) : null}
          <AdvancedSection
            title={L("generated.currentHostMissionEvidenceAndArtifacts")}
            meta={`${hostRuns.length} ${L("generated.runs")} · ${evidenceRefs.length} ${L("generated.evidence.e50decc2")}`}
            className="compact-advanced host-supporting-detail"
          >
          <h3>{L("generated.currentHostRun")}</h3>
          <div className="table-shell compact-table">
            <table>
              <thead>
                <tr>
                  <th>{L("generated.run")}</th>
                  <th>{L("generated.status")}</th>
                  <th>{L("generated.target")}</th>
                  <th>{L("generated.action")}</th>
                </tr>
              </thead>
              <tbody>
                {hostRuns.length ? (
                  hostRuns.map((run: any, index: number) => (
                    <tr key={run.run_id} className={run.run_id === selectedHostRunId ? "row-selected" : ""}>
                      <td>
                        {L("generated.target")} #{index + 1}
                        {run.run_id === selectedHostRunId ? <Badge tone="ok">{L("generated.current.d9a5ede4")}</Badge> : null}
                      </td>
                      <td><Badge tone={run.status}>{hostStatusLabel(run.status, L)}</Badge></td>
                      <td>{run.handoff?.target?.host || run.handoff?.target?.ip || run.handoff?.target?.url || "-"}</td>
                      <td>
                        {run.status === "prepared" ? (
                          <Button size="small" type="primary" onClick={onOpenCockpit}>
                            {L("generated.openRecoveryConversation")}
                          </Button>
                        ) : null}
                        <Button
                          size="small"
                          danger
                          icon={<CloseCircleOutlined />}
                          disabled={TERMINAL_HOST_RUN_STATUSES.has(run.status)}
                          onClick={() => runAction(() => cancelHostRun(run.run_id), L("generated.cancelHostRunFailed"))}
                        >
                          {L("generated.cancel.68f563da")}
                        </Button>
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={4}>{L("generated.noHostRunPrepared")}</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          <h3>{L("generated.evidenceSummary")}</h3>
          <div className="summary-strip">
            <span>{evidenceCounts.web_asset || 0} Stage 1</span>
            <span>{evidenceCounts.host_pentest || 0} Stage 2</span>
            <span>{evidenceRefs.length} {L("generated.total")}</span>
          </div>
          <div className="compact-list">
            {evidenceRefs.slice(0, 6).map((ref: any) => (
              <p key={ref.evidence_id}>
                <strong>{stageLabel(ref.stage, L)}</strong> {evidenceTypeLabel(ref.evidence_type, L)} · {targetLabel(ref.target_binding)}
              </p>
            ))}
            {!evidenceRefs.length && <Empty>{L("generated.noEvidenceRefsYet")}</Empty>}
          </div>

          <h3>{L("generated.hostEvidencePackages")}</h3>
          <div className="summary-strip">
            <span>{hostEvidenceSyncs.length} {L("generated.evidencePackageS")}</span>
            <span>{hostEvidenceSyncs.reduce((count: number, sync: any) => count + sync.evidence_ref_count, 0)} Evidence</span>
            <span>{hostEvidenceSyncs.reduce((count: number, sync: any) => count + sync.artifact_count, 0)} {L("generated.artifact")}</span>
            <span>{new Set(hostEvidenceSyncs.map((sync: any) => sync.run_id)).size} {L("generated.runS")}</span>
          </div>
          <AdvancedSection
            title={L("generated.inspectCurrentEvidencePackage")}
            meta={selectedHostEvidenceSyncRecord ? compact(selectedHostEvidenceSyncRecord.sync_id, 18) : undefined}
            className="compact-advanced"
          >
              {selectedHostEvidenceSyncRecord ? (
                <div className="callout">
              <p>
                <Tooltip title={selectedHostEvidenceSyncRecord.sync_id}>
                  <code>{L("generated.evidencePackages")} #{compact(selectedHostEvidenceSyncRecord.sync_id, 12)}</code>
                </Tooltip>
                {" / "}
                <Tooltip title={selectedHostEvidenceSyncRecord.run_id}>
                  <code>{L("generated.run")} #{compact(selectedHostEvidenceSyncRecord.run_id, 12)}</code>
                </Tooltip>
                {selectedHostEvidenceSyncRecord.sync_id === latestHostEvidenceSync?.sync_id && <Badge tone="ready">{L("generated.latest.73438282")}</Badge>}
                {selectedHostEvidenceSyncRecord.sync_id === selectedHostEvidenceSyncId && <Badge tone="ok">{L("generated.inspecting")}</Badge>}
              </p>
              <p>
                {L("generated.event")}{" "}
                {selectedHostEvidenceSyncDetail?.event?.event_id
                  ? <Tooltip title={selectedHostEvidenceSyncDetail.event.event_id}><code>{compact(selectedHostEvidenceSyncDetail.event.event_id, 18)}</code></Tooltip>
                    : L("generated.loadingLineage")}{" "}
                / {selectedHostEvidenceSyncDetail?.event?.event_type
                  ? hostEventLabel(selectedHostEvidenceSyncDetail.event.event_type, L)
                  : L("generated.syncEvent")} /{" "}
                {selectedHostEvidenceSyncDetail ? compact(selectedHostEvidenceSyncDetail.event.created_at, 18) : "-"}
              </p>
              <p>
                {L("generated.runDirectory")} {compact(selectedHostEvidenceSyncRecord.run_dir, 72)} / {L("generated.sessionDirectory")}{" "}
                {selectedHostEvidenceSyncRecord.session_available
                  ? compact(selectedHostEvidenceSyncRecord.session_dir || "-", 72)
                  : L("generated.missing")}
              </p>
              <p>
                {L("generated.latestRecap")}{" "}
                {compact(selectedHostEvidenceSyncRecord.latest_recap_headline || selectedHostEvidenceSyncRecord.latest_checkpoint || "-", 72)} /{" "}
                {selectedHostEvidenceSyncRecord.evidence_ref_count} {L("generated.evidenceRefS")}
              </p>
              <p>
                {L("generated.artifacts")} {selectedHostEvidenceSyncRecord.artifact_count} / {selectedHostEvidenceSyncRecord.raw_artifact_count} {L("generated.raw")} /{" "}
                {selectedHostEvidenceSyncRecord.support_artifact_count} {L("generated.support")}
                {Object.keys(selectedHostEvidenceArtifactCounts).length
                  ? ` / ${Object.entries(selectedHostEvidenceArtifactCounts)
                      .map(([kind, count]) => `${artifactKindLabel(kind, L)}: ${count}`)
                      .join(", ")}`
                  : ""}
              </p>
              <p>{selectedHostEvidenceSyncRecord.warnings.length ? selectedHostEvidenceSyncRecord.warnings.join(" / ") : L("generated.noSyncWarnings")}</p>
              <Space className="host-evidence-filter-row" wrap>
                <Input
                  value={hostEvidenceArtifactSearch}
                  onChange={(event) => setHostEvidenceArtifactSearch(event.target.value)}
                  placeholder={L("generated.filterArtifactPathHashToolStream")}
                  aria-label={L("generated.artifactFilter")}
                />
                <Select
                  className="host-evidence-scope-select"
                  value={hostEvidenceArtifactScope}
                  onChange={(value) => setHostEvidenceArtifactScope(value as "all" | "raw" | "support")}
                  aria-label={L("generated.artifactScope")}
                  options={[
                    { value: "all", label: L("generated.allArtifacts") },
                    { value: "raw", label: L("generated.rawOnly") },
                    { value: "support", label: L("generated.supportOnly") },
                  ]}
                />
              </Space>
              {selectedHostEvidenceArtifacts.length > 0 ? (
                <div className="table-shell compact-table">
                  <table>
                    <thead>
                      <tr>
                        <th>{L("generated.kind")}</th>
                        <th>{L("generated.artifact.4c07fe22")}</th>
                        <th>{L("generated.type")}</th>
                        <th>{L("generated.observed")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {selectedHostEvidenceArtifacts.slice(0, 8).map((artifact: any) => (
                        <tr key={`${selectedHostEvidenceSyncRecord.sync_id}-${artifact.kind}-${artifact.sequence}-${artifact.artifact_uri}`}>
                          <td>{artifactKindLabel(artifact.kind, L)}</td>
                          <td>
                            <div>{compact(artifact.artifact_uri, 64)}</div>
                            <div className="muted">
                              {artifact.artifact_hash ? compact(artifact.artifact_hash, 40) : "-"} / seq {artifact.sequence}
                            </div>
                          </td>
                          <td>
                            {evidenceTypeLabel(artifact.evidence_type, L)}
                            <div className="muted">
                              {artifact.tool_id ? toolLabel(artifact.tool_id, L) : "-"}
                              {artifact.stream ? ` / ${streamLabel(artifact.stream, L)}` : ""}
                            </div>
                          </td>
                          <td>{compact(artifact.observed_at, 18)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <Empty>{L("generated.noArtifactSummariesMatchTheCurrentFilter")}</Empty>
              )}
              <h3>{L("generated.syncEvidenceRefs")}</h3>
              <div className="summary-strip">
                <span>{selectedHostEvidenceSyncRecord.evidence_ref_count} {L("generated.evidenceRefs")}</span>
                <span>{selectedHostEvidenceArtifactRefs.web_asset || 0} Stage 1</span>
                <span>{selectedHostEvidenceArtifactRefs.host_pentest || 0} Stage 2</span>
              </div>
              {selectedHostEvidenceSyncRecord.evidence_refs.length > 0 ? (
                <div className="table-shell compact-table">
                  <table>
                    <thead>
                      <tr>
                        <th>{L("generated.stage")}</th>
                        <th>{L("generated.target")}</th>
                        <th>{L("generated.evidence.fe46ceba")}</th>
                        <th>{L("generated.artifact.4c07fe22")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {selectedHostEvidenceSyncRecord.evidence_refs.slice(0, 6).map((ref: any) => (
                        <tr key={ref.evidence_id}>
                          <td>{stageLabel(ref.stage, L)}</td>
                          <td>{targetLabel(ref.target_binding)}</td>
                          <td>
                            <div>{evidenceTypeLabel(ref.evidence_type, L)}</div>
                            <div className="muted">
                              {ref.artifact_hash ? compact(ref.artifact_hash, 38) : "-"} / {L("generated.confidence")} {ref.confidence.toFixed(2)}
                            </div>
                          </td>
                          <td>
                            <div>{compact(ref.artifact_uri, 56)}</div>
                            <div className="muted">{compact(ref.observed_at, 18)}</div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <Empty>{L("generated.noSyncEvidenceRefsRecordedYet")}</Empty>
              )}
              {selectedHostEvidenceRecovery ? (
                <>
                  <h3>{L("generated.recoveryCapsule")}</h3>
                  <div className="summary-strip">
                    <span>{hostPhaseLabel(selectedHostEvidenceRecovery.session_index.latest_phase || selectedHostEvidenceRecovery.flow.latest_phase || "idle", L)}</span>
                    <span>
                      {hostLatestProgressLabel(
                        selectedHostEvidenceRecovery.session_index.latest_step_index || selectedHostEvidenceRecovery.flow.latest_step_index,
                        selectedHostEvidenceRecovery.session_index.latest_phase || selectedHostEvidenceRecovery.flow.latest_phase,
                        L,
                      )}
                    </span>
                    <span>
                      {selectedHostEvidenceRecovery.session_index.checkpoint_count || selectedHostEvidenceRecovery.flow.checkpoint_count || 0}{" "}
                      {L("generated.checkpoint.9528cb7f")}
                    </span>
                    <span>{selectedHostEvidenceRecovery.session_index.resume_ready ? L("generated.resumeReady") : L("generated.notReady")}</span>
                    <span>
                      {selectedHostEvidenceRecovery.session_index.source_run_id ? (
                        <>
                          {L("generated.sourceRun")}:{" "}
                          <Tooltip title={selectedHostEvidenceRecovery.session_index.source_run_id}>
                            <code>{compact(selectedHostEvidenceRecovery.session_index.source_run_id, 12)}</code>
                          </Tooltip>
                        </>
                      ) : L("generated.noFork")}
                    </span>
                  </div>
                  <div className="table-shell compact-table">
                    <table>
                      <thead>
                        <tr>
                          <th>{L("generated.checkpoint")}</th>
                          <th>{L("generated.phaseStep")}</th>
                          <th>{L("generated.pending.7f25ba54")}</th>
                          <th>{L("generated.created.42b2dfad")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {selectedHostEvidenceRecovery.checkpoint_summaries.length ? (
                          selectedHostEvidenceRecovery.checkpoint_summaries.slice(-4).map((checkpoint: any, index: number) => (
                            <tr key={`${selectedHostEvidenceRecovery.run_id}-${checkpoint.checkpoint_id}`}>
                              <td>
                                <Tooltip title={checkpoint.checkpoint_id}>
                                  <strong>{checkpointDisplayLabel(index + 1, L)}</strong>
                                </Tooltip>
                                {checkpoint.is_latest && <Badge tone="ready">{L("generated.latest.73438282")}</Badge>}
                              </td>
                              <td>
                                {hostPhaseLabel(checkpoint.phase, L)} · {hostStepLabel(checkpoint.step_index, checkpoint.phase, L)}
                                <div className="muted">{hostEventLabel(checkpoint.event || "checkpoint", L)}</div>
                              </td>
                              <td>{checkpoint.pending_actions.map((action: string) => controlActionLabel(action, L)).join(", ") || "-"}</td>
                              <td>{compact(checkpoint.created_at, 18)}</td>
                            </tr>
                          ))
                        ) : (
                          <tr>
                            <td colSpan={4}>{L("generated.noCheckpointTrailRecordedYet")}</td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>
                  <div className="table-shell compact-table">
                    <table>
                      <thead>
                        <tr>
                          <th>{L("generated.timestamp")}</th>
                          <th>{L("generated.event")}</th>
                          <th>{L("generated.summary")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {selectedHostEvidenceRecovery.transcript_tail.length ? (
                          selectedHostEvidenceRecovery.transcript_tail.slice(-6).map((entry: any) => (
                            <tr key={`${selectedHostEvidenceRecovery.run_id}-${entry.timestamp}-${entry.event_type}-${entry.summary}`}>
                              <td>{compact(entry.timestamp, 18)}</td>
                              <td>
                                {hostEventLabel(entry.event_type, L)}
                                <div className="muted">
                                  {hostPhaseLabel(entry.phase, L)} · {hostStepLabel(entry.step_index, entry.phase, L)}
                                </div>
                              </td>
                              <td>{compact(entry.summary, 96)}</td>
                            </tr>
                          ))
                        ) : (
                          <tr>
                            <td colSpan={3}>{L("generated.noTranscriptTailAvailable")}</td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>
                </>
              ) : (
                <Empty>{L("generated.recoveryCapsuleNotLoadedYet")}</Empty>
              )}
                </div>
              ) : (
                <Empty>{L("generated.noHostEvidenceSyncsYet")}</Empty>
              )}
          </AdvancedSection>
          <p className="muted">
            {L("generated.onlyTheCurrentHostMissionEvidenceIsShownHereOpenOtherTargets")}
          </p>
          <div className="table-shell compact-table">
            <table>
              <thead>
                <tr>
                  <th>{L("generated.sync")}</th>
                  <th>Run / {L("generated.synced")}</th>
                  <th>{L("generated.refs")}</th>
                  <th>{L("generated.artifacts.e9aef43e")}</th>
                  <th>{L("generated.snapshot")}</th>
                  <th>{L("generated.recapWarnings")}</th>
                </tr>
              </thead>
              <tbody>
                {hostEvidenceSyncsForSelectedRun.map((sync: any, index: number) => (
                  <tr key={sync.sync_id} className={sync.sync_id === selectedHostEvidenceSync?.sync_id ? "row-selected" : ""}>
                    <td>
                      <strong>{L("generated.package")} #{index + 1}</strong>
                      {sync.run_id === selectedHostRunId && <Badge tone="ready">{L("generated.selectedRun")}</Badge>}
                      {sync.sync_id === selectedHostEvidenceSyncId && <Badge tone="ok">{L("generated.inspecting")}</Badge>}
                      <div>
                        <Button size="small" onClick={() => setSelectedHostEvidenceSyncId(sync.sync_id)}>
                          {L("generated.inspect")}
                        </Button>
                      </div>
                    </td>
                    <td>
                      {sync.run_id === selectedHostRunId ? L("generated.currentTarget") : L("generated.otherTarget")}
                      <div className="muted">{compact(sync.synced_at, 18)}</div>
                    </td>
                    <td>{sync.evidence_ref_count}</td>
                    <td>
                      {sync.artifact_count}
                      <div className="muted">
                        {sync.raw_artifact_count} {L("generated.raw")} / {sync.support_artifact_count} {L("generated.support")}
                      </div>
                    </td>
                    <td>
                      <Badge tone={sync.snapshot_ok ? "ok" : "warn"}>{sync.snapshot_ok ? L("generated.snapshotOk") : L("generated.snapshotWarn")}</Badge>
                    </td>
                    <td>
                      <div>{compact(sync.latest_recap_headline || sync.latest_checkpoint || "-", 48)}</div>
                      <div className="muted">{sync.warnings.length ? sync.warnings.join(" / ") : L("generated.noWarnings")}</div>
                    </td>
                  </tr>
                ))}
                {!hostEvidenceSyncsForSelectedRun.length && (
                  <tr>
                    <td colSpan={6}>{L("generated.noHostEvidenceSyncsRecordedYet")}</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          </AdvancedSection>
        </Panel>
  );
}
