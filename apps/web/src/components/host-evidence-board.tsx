import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { CloseCircleOutlined, EyeOutlined, FileTextOutlined, ReloadOutlined, SettingOutlined } from "@ant-design/icons";
import { Button, Input, Select, Space } from "antd";

import { Badge, Empty, Panel } from "./ui";
import { AdvancedSection } from "./product-workspace";
import { useI18n } from "../i18n";
import { compact, runtimeTaskTone } from "../ui-format";

type HostEvidenceBoardProps = Record<string, any>;

export function HostEvidencePanel(props: HostEvidenceBoardProps) {
  const { locale } = useI18n();
  const L = (zh: string, en: string) => (locale === "zh-CN" ? zh : en);
  const {
    hostModelReady,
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
  const selectedRunStatus = selectedHostRun?.status ? hostStatusLabel(selectedHostRun.status, L) : L("未选择", "not selected");
  const selectedRunPhase = hostStageState?.state?.phase ? hostPhaseLabel(hostStageState.state.phase, L) : L("待加载", "pending load");
  const selectedRunTarget = selectedHostRun ? hostRunTargetLabel(selectedHostRun) : recoveryNotice;
  const pendingGateIds = hostStageState?.state?.pending_gate_ids || [];
  const currentNextAction = hostStageState?.state?.next_action || "";
  const proofLoopTasks = hostStageState?.node_tasks || [];
  const requiresHostRuntimeStart = Boolean(
    selectedHostRun?.status === "prepared" || pendingGateIds.includes("host_runtime_start"),
  );
  const hasPendingGate = requiresHostRuntimeStart || selectedHostActionGateIds.length > 0;
  const materializeForSelected = Boolean(selectedHostRun && lastHostStageMaterialize?.run_id === selectedHostRun.run_id);
  const envelopeForSelected = Boolean(selectedHostRun && lastRuntimeTaskExecutionEnvelope?.host_run_id === selectedHostRun.run_id);
  const stageRunForSelected = Boolean(selectedHostRun && lastHostStageRun?.run_id === selectedHostRun.run_id);
  const hostActionTitle = hostNextActionTitle(
    {
      selectedHostRun,
      hostStageState,
      hostModelReady,
      hasPendingGate,
      proofLoopTasks,
    },
    L,
  );
  const hostActionHint = hostNextActionHint(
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
        <Panel title={L("Host 深测控制台", "Host pentest console")} eyebrow={L("第二阶段深测", "Stage 2")} span="span-12">
          {!hostModelReady && (
            <div className="warning-box">
              {L(
                "Host Pentest Agent 角色模型还没有配置。你可以继续审查已准备的 run，真实推进前建议先到设置中心补齐模型。",
                "The Host Pentest Agent model profile is not configured. Prepared runs remain reviewable; configure the model before real execution.",
              )}
            </div>
          )}

          <div className="host-run-hero">
            <div className="host-run-main">
              <div className="host-run-title">
                <span>{L("当前目标", "Current target")}</span>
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
              <span>{L("下一步", "Next")}</span>
              <strong>{hostActionTitle}</strong>
              <p>{hostActionHint}</p>
            </div>
          </div>

          {selectedHostRun ? (
            <div className="host-proof-console">
              {selectedHostRun.status === "failed" ? (
                <div className="host-run-failure" role="alert">
                  <div>
                    <strong>{L("Host Agent 运行失败", "Host Agent run failed")}</strong>
                    <p>{hostFailureSummary(selectedHostRun.last_message, L)}</p>
                    <small>{L("先查看失败摘要与恢复建议；有 checkpoint 时可恢复，否则可从当前 Handoff 重新准备。", "Review the failure summary and recovery guidance. Resume from a checkpoint when available, or prepare a new run from the handoff.")}</small>
                    {selectedHostRun.last_message ? (
                      <AdvancedSection title={L("技术详情", "Technical detail")} className="host-failure-detail compact-advanced">
                        <code>{selectedHostRun.last_message}</code>
                      </AdvancedSection>
                    ) : null}
                  </div>
                  <Space className="button-row host-failure-actions" wrap>
                    <Button type="primary" icon={<SettingOutlined />} onClick={onOpenSettings}>
                      {L("检查模型设置", "Review model settings")}
                    </Button>
                    <Button onClick={onRetryFromAssets}>
                      {L("从当前资产重新创建", "Create a new run")}
                    </Button>
                    <Button icon={<FileTextOutlined />} onClick={onOpenReports}>
                      {L("查看失败报告", "View failure report")}
                    </Button>
                  </Space>
                </div>
              ) : null}
              {hasPendingGate ? (
                <div className="host-gate-callout">
                  <div>
                    <strong>
                      {requiresHostRuntimeStart
                        ? L("Host Agent 等待启动确认", "Host Agent is waiting to start")
                        : L("Host Agent 正在等待你的确认", "Host Agent is waiting for your approval")}
                    </strong>
                    <p>
                      {requiresHostRuntimeStart
                        ? L("确认目标、模型和风险模式后启动隔离的 Host Runtime。", "Review target, model and risk mode, then start the isolated Host Runtime.")
                        : selectedHostActionGateIds.map((gateId: string) => hostGateLabel(gateId, L)).join(" / ")}
                    </p>
                  </div>
                  <Button type="primary" onClick={() => onOpenCockpit?.()}>
                    {requiresHostRuntimeStart
                      ? L("前往 Agent 对话确认并启动", "Review and start in Agent Chat")
                      : L("前往 Agent 对话确认", "Review in Agent Chat")}
                  </Button>
                </div>
              ) : selectedHostRun.status !== "failed" ? (
                <div className="host-gate-ready">
                  <strong>{L("当前无需人工确认", "No operator approval required now")}</strong>
                  <span>{L("Agent 可以继续推进当前 proof-loop；如进入高风险动作，Human Gate 会在这里出现。", "The Agent can continue this proof-loop. Human Gate will appear here before high-risk actions.")}</span>
                </div>
              ) : null}

              {hostStageState ? (
                <>
                  <div className="summary-strip host-summary-strip">
                    <span>{hostStageState.graph.nodes.length} {L("阶段节点", "stage nodes")}</span>
                    <span>{hostStageState.state.evidence_refs.length} {L("证据", "Evidence")}</span>
                    <span>{hostStageState.state.skill_refs.length} Skills</span>
                    <span>{hostStageState.state.knowledge_refs.length} Knowledge</span>
                    <span>{numberValue(stageMetrics.tool_loop_turn_count)} {L("轮工具观察", "tool observations")}</span>
                    <span>{hostStageState.state.checkpoint_refs.length} {L("检查点", "Checkpoint")}</span>
                  </div>

                  {pendingGateIds.length ? (
                    <p className="muted">
                      {L("等待确认：", "Pending gates: ")}
                      {pendingGateIds.map((gateId: string) => hostGateLabel(gateId, L)).join(" / ")}
                    </p>
                  ) : null}

                  <div className="host-proof-step-grid">
                    {proofLoopTasks.length ? (
                      proofLoopTasks.slice(0, 8).map((task: any) => (
                        <div className={`host-proof-step-card ${task.requires_human_gate ? "needs-gate" : ""}`} key={task.task_id}>
                          <div className="worker-report-head">
                            <strong>{hostPhaseLabel(task.node_id, L)}</strong>
                            <Badge tone={runtimeTaskTone(task.status)}>{hostStatusLabel(task.status, L)}</Badge>
                          </div>
                          <p>
                            {task.requires_explicit_host_runtime_start
                              ? L("需要启动确认：", "Needs start approval: ")
                              : task.requires_human_gate
                                ? L("需要人工确认：", "Needs operator approval: ")
                                : ""}
                            {hostNextActionSummary(task.next_action, task.node_id, L)}
                          </p>
                          <div className="tool-call-strip compact-tool-strip">
                            <span>{L("工具", "tools")} {task.tool_intent_count}</span>
                            <span>{L("资源", "resources")} {task.resource_read_intent_count}</span>
                            {task.reasoning_patterns?.slice(0, 2).map((pattern: string) => (
                              <span key={`${task.task_id}-${pattern}`}>{reasoningPatternLabel(pattern, L)}</span>
                            ))}
                          </div>
                          <Button
                            size="small"
                            icon={<EyeOutlined />}
                            onClick={() =>
                              runAction(
                                () => loadRuntimeTaskExecutionEnvelope(task.task_id),
                                L("加载 Host Agent 执行摘要失败", "Load Host Agent execution summary failed"),
                              )
                            }
                          >
                            {L("查看摘要", "View summary")}
                          </Button>
                        </div>
                      ))
                    ) : (
                      <Empty>{L("Host proof-loop 任务尚未生成。", "Host proof-loop tasks are not materialized yet.")}</Empty>
                    )}
                  </div>
                </>
              ) : (
                <Empty>{L("选择一个 Host run 后加载阶段状态。", "Select a Host run to load its framework stage state.")}</Empty>
              )}

              <Space className="button-row host-control-row" wrap>
                <Button icon={<ReloadOutlined />} onClick={() => runAction(() => loadHostRunRecovery(currentEngagementId, selectedHostRun.run_id), L("加载 Host 阶段失败", "Load Host stage failed"))}>
                  {L("刷新阶段状态", "Reload stage")}
                </Button>
                {!hasPendingGate && !TERMINAL_HOST_RUN_STATUSES.has(selectedHostRun.status) ? (
                  <Button type="primary" onClick={onOpenCockpit}>{L("返回 Agent 会话", "Open Agent conversation")}</Button>
                ) : null}
              </Space>

              <AdvancedSection
                title={L("高级执行详情", "Advanced execution details")}
                className="compact-advanced host-runtime-detail"
                bodyClassName="host-runtime-advanced-grid"
              >
                  {materializeForSelected ? (
                    <div className="worker-report">
                      <strong>{L("最近任务生成", "Latest materialization")}</strong>
                      <p className="muted">
                        {lastHostStageMaterialize.created_task_ids.length} {L("新建", "created")} /{" "}
                        {lastHostStageMaterialize.reused_task_ids.length} {L("复用", "reused")}
                      </p>
                      {lastHostStageMaterialize.host_stage_context_file ? (
                        <p className="muted">{L("上下文文件", "Context file")} {compact(lastHostStageMaterialize.host_stage_context_file, 90)}</p>
                      ) : null}
                    </div>
                  ) : null}
                  {envelopeForSelected ? (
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
                              <strong>{L("Agent 执行摘要", "Agent execution summary")}</strong>
                              <Badge tone="neutral">{hostPhaseLabel(String(envelope.node_id || "node"), L)}</Badge>
                            </div>
                            <p className="muted">
                              {patterns.map((pattern: string) => reasoningPatternLabel(pattern, L)).join(" + ") || L("已规划", "planned")} · {L("工具", "tools")}{" "}
                              {toolIntents.length} · {L("资源", "resources")} {resourceReads.length}
                            </p>
                            {toolIntents.length ? (
                              <p className="muted">
                                {L("工具计划", "Tool plan")}:{" "}
                                {toolIntents
                                  .map((tool: any) => `${String(tool.tool_id || "-")}${Boolean(tool.requires_human_gate) ? ` ${L("需确认", "gate")}` : ""}`)
                                  .join(", ")}
                              </p>
                            ) : null}
                            {resourceReads.length ? (
                              <p className="muted">
                                {L("按需读取", "Resource reads")}:{" "}
                                {resourceReads.map((resource: any) => `${String(resource.mode || "head")}:${compact(resource.uri, 48)}`).join(", ")}
                              </p>
                            ) : null}
                            {criteria.length ? <p className="muted">{L("成功标准", "Success criteria")}: {criteria.map((item: any) => compact(item, 120)).join(" · ")}</p> : null}
                            {requirements.length ? (
                              <p className="muted">{L("证据要求", "Evidence requirements")}: {requirements.map((item: any) => compact(item, 120)).join(" · ")}</p>
                            ) : null}
                          </>
                        );
                      })()}
                    </div>
                  ) : null}
                  {stageRunForSelected ? (
                    <div className="worker-report">
                      <div className="worker-report-head">
                        <strong>{L("最近阶段推进", "Latest stage run")}</strong>
                        <Badge tone={lastHostStageRun.status === "completed" ? "ok" : lastHostStageRun.status === "failed" ? "bad" : "warn"}>
                          {hostStatusLabel(lastHostStageRun.status, L)}
                        </Badge>
                      </div>
                      <p className="muted">
                        {lastHostStageRun.node_executions.length} {L("个节点已执行", "node(s) executed")}
                        {typeof lastHostStageRun.metrics.entrypoint === "string" ? ` · ${L("入口", "entry")} ${lastHostStageRun.metrics.entrypoint}` : ""}
                      </p>
                      {lastHostStageRun.node_executions.slice(0, 5).map((execution: any) => (
                        <div className="compact-list-item" key={`${execution.node_id}:${execution.task_id || execution.status}`}>
                          <p className="muted">
                            {hostPhaseLabel(execution.node_id, L)}：{hostStatusLabel(execution.status, L)} · {compact(execution.summary, 180)}
                          </p>
                          <p className="muted">
                            Agent {execution.reasoning_patterns.slice(0, 3).map((pattern: string) => reasoningPatternLabel(pattern, L)).join(" + ") || L("已规划", "planned")} ·{" "}
                            {L("工具", "tools")} {execution.tool_intent_count} · {L("资源", "resources")} {execution.resource_read_intent_count}
                            {execution.reflection_required ? ` · ${L("反思修复", "reflection")}` : ""}
                            {execution.judge_required ? ` · ${L("证据裁判", "judge")}` : ""}
                          </p>
                        </div>
                      ))}
                      {lastHostStageRun.notes.length ? <p className="muted">{compact(lastHostStageRun.notes.join(" "), 220)}</p> : null}
                    </div>
                  ) : null}
                  {!materializeForSelected && !envelopeForSelected && !stageRunForSelected ? (
                    <Empty>{L("暂无高级执行详情。", "No advanced execution detail yet.")}</Empty>
                  ) : null}
              </AdvancedSection>
            </div>
          ) : (
            <Empty>{recoveryNotice}</Empty>
          )}
          {handoffPreview ? (
            <AdvancedSection title={L("查看 Host 交接摘要", "View Host handoff summary")} className="compact-advanced">
                <div className="handoff-summary-view markdown-body">
                  <ReactMarkdown remarkPlugins={[remarkGfm]}>{handoffPreview}</ReactMarkdown>
                </div>
            </AdvancedSection>
          ) : null}
          <AdvancedSection
            title={L("当前 Host 任务的证据包与产物", "Current Host mission evidence and artifacts")}
            meta={`${hostRuns.length} ${L("个运行", "runs")} · ${evidenceRefs.length} ${L("条证据", "Evidence")}`}
            className="compact-advanced host-supporting-detail"
          >
          <h3>{L("当前 Host run", "Current Host run")}</h3>
          <div className="table-shell compact-table">
            <table>
              <thead>
                <tr>
                  <th>{L("运行", "Run")}</th>
                  <th>{L("状态", "Status")}</th>
                  <th>{L("目标", "Target")}</th>
                  <th>{L("操作", "Action")}</th>
                </tr>
              </thead>
              <tbody>
                {hostRuns.length ? (
                  hostRuns.map((run: any, index: number) => (
                    <tr key={run.run_id} className={run.run_id === selectedHostRunId ? "row-selected" : ""}>
                      <td>
                        {L("目标", "Target")} #{index + 1}
                        {run.run_id === selectedHostRunId ? <Badge tone="ok">{L("当前", "current")}</Badge> : null}
                      </td>
                      <td><Badge tone={run.status}>{hostStatusLabel(run.status, L)}</Badge></td>
                      <td>{run.handoff?.target?.host || run.handoff?.target?.ip || run.handoff?.target?.url || "-"}</td>
                      <td>
                        {run.status === "prepared" ? (
                          <Button size="small" type="primary" onClick={onOpenCockpit}>
                            {L("返回会话确认启动", "Review start in conversation")}
                          </Button>
                        ) : null}
                        <Button
                          size="small"
                          danger
                          icon={<CloseCircleOutlined />}
                          disabled={TERMINAL_HOST_RUN_STATUSES.has(run.status)}
                          onClick={() => runAction(() => cancelHostRun(run.run_id), L("取消 Host run 失败", "Cancel Host run failed"))}
                        >
                          {L("取消", "Cancel")}
                        </Button>
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={4}>{L("尚未创建 Host run。", "No Host run prepared.")}</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          <h3>{L("证据摘要", "Evidence summary")}</h3>
          <div className="summary-strip">
            <span>{evidenceCounts.web_asset || 0} Stage 1</span>
            <span>{evidenceCounts.host_pentest || 0} Stage 2</span>
            <span>{evidenceRefs.length} {L("总数", "total")}</span>
          </div>
          <div className="compact-list">
            {evidenceRefs.slice(0, 6).map((ref: any) => (
              <p key={ref.evidence_id}>
                <strong>{stageLabel(ref.stage, L)}</strong> {ref.evidence_type} · {targetLabel(ref.target_binding)}
              </p>
            ))}
            {!evidenceRefs.length && <Empty>{L("暂无 Evidence。", "No evidence refs yet.")}</Empty>}
          </div>

          <h3>{L("Host 证据包", "Host evidence packages")}</h3>
          <div className="summary-strip">
            <span>{hostEvidenceSyncs.length} {L("个证据包", "evidence package(s)")}</span>
            <span>{hostEvidenceSyncs.reduce((count: number, sync: any) => count + sync.evidence_ref_count, 0)} Evidence</span>
            <span>{hostEvidenceSyncs.reduce((count: number, sync: any) => count + sync.artifact_count, 0)} {L("产物", "artifact")}</span>
            <span>{new Set(hostEvidenceSyncs.map((sync: any) => sync.run_id)).size} {L("个 run", "run(s)")}</span>
          </div>
          <AdvancedSection
            title={L("查看当前证据包详情", "Inspect current evidence package")}
            meta={selectedHostEvidenceSyncRecord ? compact(selectedHostEvidenceSyncRecord.sync_id, 18) : undefined}
            className="compact-advanced"
          >
              {selectedHostEvidenceSyncRecord ? (
                <div className="callout">
              <p>
                <strong>{selectedHostEvidenceSyncRecord.sync_id}</strong> / {selectedHostEvidenceSyncRecord.run_id}
                {selectedHostEvidenceSyncRecord.sync_id === latestHostEvidenceSync?.sync_id && <Badge tone="ready">{L("最新", "latest")}</Badge>}
                {selectedHostEvidenceSyncRecord.sync_id === selectedHostEvidenceSyncId && <Badge tone="ok">{L("查看中", "inspecting")}</Badge>}
              </p>
              <p>
                {L("事件", "Event")}{" "}
                {selectedHostEvidenceSyncDetail?.event?.event_id
                  ? compact(selectedHostEvidenceSyncDetail.event.event_id, 26)
                    : L("加载链路中", "loading lineage")}{" "}
                / {selectedHostEvidenceSyncDetail?.event?.event_type || L("同步事件", "sync event")} /{" "}
                {selectedHostEvidenceSyncDetail ? compact(selectedHostEvidenceSyncDetail.event.created_at, 18) : "-"}
              </p>
              <p>
                {L("运行目录", "Run directory")} {compact(selectedHostEvidenceSyncRecord.run_dir, 72)} / {L("会话目录", "session directory")}{" "}
                {selectedHostEvidenceSyncRecord.session_available
                  ? compact(selectedHostEvidenceSyncRecord.session_dir || "-", 72)
                  : L("缺失", "missing")}
              </p>
              <p>
                {L("最近摘要", "Latest recap")}{" "}
                {compact(selectedHostEvidenceSyncRecord.latest_recap_headline || selectedHostEvidenceSyncRecord.latest_checkpoint || "-", 72)} /{" "}
                {selectedHostEvidenceSyncRecord.evidence_ref_count} {L("证据引用", "evidence ref(s)")}
              </p>
              <p>
                {L("证据产物", "Artifacts")} {selectedHostEvidenceSyncRecord.artifact_count} / {selectedHostEvidenceSyncRecord.raw_artifact_count} {L("原始输出", "raw")} /{" "}
                {selectedHostEvidenceSyncRecord.support_artifact_count} {L("支撑材料", "support")}
                {Object.keys(selectedHostEvidenceArtifactCounts).length
                  ? ` / ${Object.entries(selectedHostEvidenceArtifactCounts)
                      .map(([kind, count]) => `${kind}:${count}`)
                      .join(", ")}`
                  : ""}
              </p>
              <p>{selectedHostEvidenceSyncRecord.warnings.length ? selectedHostEvidenceSyncRecord.warnings.join(" / ") : L("无同步提醒。", "No sync warnings.")}</p>
              <Space className="host-evidence-filter-row" wrap>
                <Input
                  value={hostEvidenceArtifactSearch}
                  onChange={(event) => setHostEvidenceArtifactSearch(event.target.value)}
                  placeholder={L("筛选 artifact 路径、hash、工具或输出流", "Filter artifact path, hash, tool, stream")}
                  aria-label={L("产物筛选", "Artifact filter")}
                />
                <Select
                  className="host-evidence-scope-select"
                  value={hostEvidenceArtifactScope}
                  onChange={(value) => setHostEvidenceArtifactScope(value as "all" | "raw" | "support")}
                  aria-label={L("产物范围", "Artifact scope")}
                  options={[
                    { value: "all", label: L("全部产物", "All artifacts") },
                    { value: "raw", label: L("仅原始输出", "Raw only") },
                    { value: "support", label: L("仅支撑材料", "Support only") },
                  ]}
                />
              </Space>
              {selectedHostEvidenceArtifacts.length > 0 ? (
                <div className="table-shell compact-table">
                  <table>
                    <thead>
                      <tr>
                        <th>{L("类型", "Kind")}</th>
                        <th>{L("产物", "Artifact")}</th>
                        <th>{L("证据类型", "Type")}</th>
                        <th>{L("观测时间", "Observed")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {selectedHostEvidenceArtifacts.slice(0, 8).map((artifact: any) => (
                        <tr key={`${selectedHostEvidenceSyncRecord.sync_id}-${artifact.kind}-${artifact.sequence}-${artifact.artifact_uri}`}>
                          <td>{artifact.kind}</td>
                          <td>
                            <div>{compact(artifact.artifact_uri, 64)}</div>
                            <div className="muted">
                              {artifact.artifact_hash ? compact(artifact.artifact_hash, 40) : "-"} / seq {artifact.sequence}
                            </div>
                          </td>
                          <td>
                            {artifact.evidence_type}
                            <div className="muted">
                              {artifact.tool_id || "-"}{artifact.stream ? ` / ${artifact.stream}` : ""}
                            </div>
                          </td>
                          <td>{compact(artifact.observed_at, 18)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <Empty>{L("没有匹配当前筛选的 artifact。", "No artifact summaries match the current filter.")}</Empty>
              )}
              <h4>{L("同步 Evidence", "Sync evidence refs")}</h4>
              <div className="summary-strip">
                <span>{selectedHostEvidenceSyncRecord.evidence_ref_count} {L("证据引用", "evidence refs")}</span>
                <span>{selectedHostEvidenceArtifactRefs.web_asset || 0} Stage 1</span>
                <span>{selectedHostEvidenceArtifactRefs.host_pentest || 0} Stage 2</span>
              </div>
              {selectedHostEvidenceSyncRecord.evidence_refs.length > 0 ? (
                <div className="table-shell compact-table">
                  <table>
                    <thead>
                      <tr>
                        <th>{L("阶段", "Stage")}</th>
                        <th>{L("目标", "Target")}</th>
                        <th>{L("证据", "Evidence")}</th>
                        <th>{L("产物", "Artifact")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {selectedHostEvidenceSyncRecord.evidence_refs.slice(0, 6).map((ref: any) => (
                        <tr key={ref.evidence_id}>
                          <td>{stageLabel(ref.stage, L)}</td>
                          <td>{targetLabel(ref.target_binding)}</td>
                          <td>
                            <div>{ref.evidence_type}</div>
                            <div className="muted">
                              {ref.artifact_hash ? compact(ref.artifact_hash, 38) : "-"} / {L("置信度", "confidence")} {ref.confidence.toFixed(2)}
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
                <Empty>{L("暂无同步 Evidence。", "No sync evidence refs recorded yet.")}</Empty>
              )}
              {selectedHostEvidenceRecovery ? (
                <>
                  <h4>{L("恢复胶囊", "Recovery capsule")}</h4>
                  <div className="summary-strip">
                    <span>{hostPhaseLabel(selectedHostEvidenceRecovery.session_index.latest_phase || selectedHostEvidenceRecovery.flow.latest_phase || "idle", L)}</span>
                    <span>{L("步骤", "step")} {selectedHostEvidenceRecovery.session_index.latest_step_index || selectedHostEvidenceRecovery.flow.latest_step_index || 0}</span>
                    <span>{selectedHostEvidenceRecovery.session_index.checkpoint_count || selectedHostEvidenceRecovery.flow.checkpoint_count || 0} Checkpoint</span>
                    <span>{selectedHostEvidenceRecovery.session_index.resume_ready ? L("可恢复", "resume ready") : L("未就绪", "not ready")}</span>
                    <span>{selectedHostEvidenceRecovery.session_index.source_run_id ? `fork ${compact(selectedHostEvidenceRecovery.session_index.source_run_id, 18)}` : L("无分叉来源", "no fork")}</span>
                  </div>
                  <div className="table-shell compact-table">
                    <table>
                      <thead>
                        <tr>
                          <th>{L("检查点", "Checkpoint")}</th>
                          <th>{L("阶段 / 步骤", "Phase / step")}</th>
                          <th>{L("待处理", "Pending")}</th>
                          <th>{L("创建时间", "Created")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {selectedHostEvidenceRecovery.checkpoint_summaries.length ? (
                          selectedHostEvidenceRecovery.checkpoint_summaries.slice(-4).map((checkpoint: any) => (
                            <tr key={`${selectedHostEvidenceRecovery.run_id}-${checkpoint.checkpoint_id}`}>
                              <td>
                                <strong>{compact(checkpoint.checkpoint_id, 24)}</strong>
                                {checkpoint.is_latest && <Badge tone="ready">{L("最新", "latest")}</Badge>}
                              </td>
                              <td>
                                {hostPhaseLabel(checkpoint.phase, L)} / {L("步骤", "step")} {checkpoint.step_index}
                                <div className="muted">{hostEventLabel(checkpoint.event || "checkpoint", L)}</div>
                              </td>
                              <td>{checkpoint.pending_actions.map((action: string) => controlActionLabel(action, L)).join(", ") || "-"}</td>
                              <td>{compact(checkpoint.created_at, 18)}</td>
                            </tr>
                          ))
                        ) : (
                          <tr>
                            <td colSpan={4}>{L("暂无 checkpoint 轨迹。", "No checkpoint trail recorded yet.")}</td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>
                  <div className="table-shell compact-table">
                    <table>
                      <thead>
                        <tr>
                          <th>{L("时间", "Timestamp")}</th>
                          <th>{L("事件", "Event")}</th>
                          <th>{L("摘要", "Summary")}</th>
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
                                  {hostPhaseLabel(entry.phase, L)} / {L("步骤", "step")} {entry.step_index ?? "-"}
                                </div>
                              </td>
                              <td>{compact(entry.summary, 96)}</td>
                            </tr>
                          ))
                        ) : (
                          <tr>
                            <td colSpan={3}>{L("暂无会话尾部记录。", "No transcript tail available.")}</td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>
                </>
              ) : (
                <Empty>{L("尚未加载恢复胶囊。", "Recovery capsule not loaded yet.")}</Empty>
              )}
                </div>
              ) : (
                <Empty>{L("暂无 Host 证据同步。", "No Host evidence syncs yet.")}</Empty>
              )}
          </AdvancedSection>
          <p className="muted">
            {L("这里只展示当前 Host Mission 的证据包；其它目标请从任务中心打开。", "Only the current Host Mission evidence is shown here. Open other targets from the Task Center.")}
          </p>
          <div className="table-shell compact-table">
            <table>
              <thead>
                <tr>
                  <th>{L("同步批次", "Sync")}</th>
                  <th>Run / {L("同步时间", "synced")}</th>
                  <th>{L("证据引用", "Refs")}</th>
                  <th>{L("产物", "Artifacts")}</th>
                  <th>{L("快照", "Snapshot")}</th>
                  <th>{L("摘要 / 提醒", "Recap / warnings")}</th>
                </tr>
              </thead>
              <tbody>
                {hostEvidenceSyncsForSelectedRun.map((sync: any, index: number) => (
                  <tr key={sync.sync_id} className={sync.sync_id === selectedHostEvidenceSync?.sync_id ? "row-selected" : ""}>
                    <td>
                      <strong>{L("证据包", "Package")} #{index + 1}</strong>
                      {sync.run_id === selectedHostRunId && <Badge tone="ready">{L("已选 run", "selected run")}</Badge>}
                      {sync.sync_id === selectedHostEvidenceSyncId && <Badge tone="ok">{L("查看中", "inspecting")}</Badge>}
                      <div>
                        <Button size="small" onClick={() => setSelectedHostEvidenceSyncId(sync.sync_id)}>
                          {L("查看", "Inspect")}
                        </Button>
                      </div>
                    </td>
                    <td>
                      {sync.run_id === selectedHostRunId ? L("当前目标", "Current target") : L("其它目标", "Other target")}
                      <div className="muted">{compact(sync.synced_at, 18)}</div>
                    </td>
                    <td>{sync.evidence_ref_count}</td>
                    <td>
                      {sync.artifact_count}
                      <div className="muted">
                        {sync.raw_artifact_count} {L("原始输出", "raw")} / {sync.support_artifact_count} {L("支撑材料", "support")}
                      </div>
                    </td>
                    <td>
                      <Badge tone={sync.snapshot_ok ? "ok" : "warn"}>{sync.snapshot_ok ? L("快照正常", "snapshot ok") : L("快照提醒", "snapshot warn")}</Badge>
                    </td>
                    <td>
                      <div>{compact(sync.latest_recap_headline || sync.latest_checkpoint || "-", 48)}</div>
                      <div className="muted">{sync.warnings.length ? sync.warnings.join(" / ") : L("无提醒。", "No warnings.")}</div>
                    </td>
                  </tr>
                ))}
                {!hostEvidenceSyncsForSelectedRun.length && (
                  <tr>
                    <td colSpan={6}>{L("暂无 Host 证据同步记录。", "No Host evidence syncs recorded yet.")}</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          </AdvancedSection>
        </Panel>
  );
}

export function RunRecoveryPanel(props: HostEvidenceBoardProps) {
  const { locale } = useI18n();
  const L = (zh: string, en: string) => (locale === "zh-CN" ? zh : en);
  const {
    hostRunRecovery,
    hostRunTargetLabel,
    tokenText,
    llmBudgetTone,
    llmRouteLabel,
    latestRecapHeadline,
    memoryNames,
    recoveryCheckpointInput,
    setRecoveryCheckpointInput,
    prepareResumeHostRun,
    syncHostRunEvidence,
    selectedHostRun,
    selectedHostRunId,
    cancelHostRun,
    TERMINAL_HOST_RUN_STATUSES,
    recoveryNotice,
    runAction,
  } = props;

  return (
        <AdvancedSection
          title={
            <span className="host-recovery-title">
              <small>{L("Checkpoint 与分叉", "Checkpoint and fork")}</small>
              <strong>{L("运行恢复与高级详情", "Run recovery and advanced details")}</strong>
            </span>
          }
          meta={
            <Badge tone={hostRunRecovery?.session_index?.resume_ready ? "ok" : "neutral"}>
              {hostRunRecovery?.session_index?.resume_ready ? L("可恢复", "Resume ready") : L("按需展开", "Open when needed")}
            </Badge>
          }
          className="panel span-12 host-recovery-section"
        >
          {hostRunRecovery ? (
            <>
              <div className="summary-strip">
                <span>{hostPhaseLabel(hostRunRecovery.session_index.latest_phase || hostRunRecovery.flow.latest_phase || "idle", L)}</span>
                <span>{L("步骤", "step")} {hostRunRecovery.session_index.latest_step_index || hostRunRecovery.flow.latest_step_index || 0}</span>
                <span>{hostRunRecovery.session_index.checkpoint_count || hostRunRecovery.flow.checkpoint_count || 0} Checkpoint</span>
                <span>{hostRunRecovery.flow.resume_count || 0} {L("次恢复", "resume(s)")}</span>
                <span>{hostRunRecovery.session_index.resume_ready ? L("可恢复", "resume ready") : L("待准备", "not ready")}</span>
                <span>{hostRunRecovery.session_index.source_run_id ? `fork ${compact(hostRunRecovery.session_index.source_run_id, 18)}` : L("无分叉来源", "no fork")}</span>
              </div>
              <div className="callout">
                <p>
                  <strong>{L("当前 Host run", "Current Host run")}</strong> · {hostRunTargetLabel(hostRunRecovery.host_run)}
                </p>
                <p>
                  {L("模型", "Model")} {hostRunRecovery.session_index.llm_provider || "-"} / {hostRunRecovery.session_index.llm_model || "-"} ·{" "}
                  {controlActionLabel(hostRunRecovery.session_index.last_control_action, L)}{" "}
                  {hostRunRecovery.session_index.last_control_reason ? ` · ${hostRunRecovery.session_index.last_control_reason}` : ""}
                </p>
                <p>
                  {L("Token 使用", "LLM usage")} {tokenText(hostRunRecovery.llm_usage?.totals?.total_tokens)} tokens ·{" "}
                  <Badge tone={llmBudgetTone(String(hostRunRecovery.llm_usage?.budget?.status || ""))}>
                    {budgetStatusLabel(String(hostRunRecovery.llm_usage?.budget?.status || "untracked"), L)}
                  </Badge>{" "}
                  {L("剩余", "remaining")} {tokenText(hostRunRecovery.llm_usage?.budget?.remaining_tokens)} / {L("上限", "limit")}{" "}
                  {tokenText(hostRunRecovery.llm_usage?.budget?.limit_tokens)}
                </p>
                <p>
                  {L("模型路线", "Model route")}{" "}
                  {hostRunRecovery.llm_usage?.last_route && llmRouteLabel(hostRunRecovery.llm_usage.last_route) !== "-"
                    ? llmRouteLabel(hostRunRecovery.llm_usage.last_route)
                    : L("未配置", "not configured")}
                  {hostRunRecovery.llm_usage?.last_route?.fallback_used ? ` · ${L("已使用备用路线", "fallback used")}` : ""}
                  {hostRunRecovery.llm_usage?.last_route?.failure_count
                    ? ` · ${hostRunRecovery.llm_usage.last_route.failure_count} ${L("条路线失败", "failed route(s)")}`
                    : ""}
                </p>
                <p>
                  Tool Runtime{" "}
                  {hostRunRecovery.tool_runtime_manifest?.available ? (
                    <>
                      {compact(hostRunRecovery.tool_runtime_manifest.runtime_model || "native", 36)}
                      {" · "}{L("内置工具", "native")} {hostRunRecovery.tool_runtime_manifest.registered_native_tool_count}
                      {" / "}{L("缺失", "missing")}{" "}
                      {hostRunRecovery.tool_runtime_manifest.missing_native_tool_count}
                      {" / "}{L("外部 MCP", "external MCP")}{" "}
                      {hostRunRecovery.tool_runtime_manifest.external_mcp_tool_count}
                    </>
                  ) : (
                    L("工具清单待生成", "tool manifest pending")
                  )}
                </p>
                {hostRunRecovery.tool_runtime_manifest?.top_native_tools?.length ? (
                  <p>
                    {L("常用内置工具", "Native tools")}{" "}
                    {hostRunRecovery.tool_runtime_manifest.top_native_tools.slice(0, 5).map((tool: any) => (
                      <span className="badge" key={tool}>
                        {compact(tool, 24)}
                      </span>
                    ))}
                  </p>
                ) : null}
                {hostRunRecovery.tool_runtime_manifest?.warnings?.length ? (
                  <p className="muted">
                    {L("工具提醒：", "Tool warnings: ")}{hostRunRecovery.tool_runtime_manifest.warnings.slice(0, 2).join(" / ")}
                  </p>
                ) : null}
                <p>
                  {L("状态快照", "Snapshot")} {hostRunRecovery.snapshot_check?.ok ? L("正常", "ok") : L("待生成", "pending")}
                  {hostRunRecovery.snapshot_check?.reason ? ` · ${hostRunRecovery.snapshot_check.reason}` : ""}
                  {hostRunRecovery.latest_recap ? ` · ${L("摘要", "recap")} ${compact(latestRecapHeadline(hostRunRecovery), 48) || L("可用", "available")}` : ""}
                </p>
                <p>
                  Skills {hostRunRecovery.session_index.recommended_skills.length} {L("推荐", "recommended")} /{" "}
                  {hostRunRecovery.session_index.loaded_skills.length} {L("已加载", "loaded")}
                  {hostRunRecovery.session_index.loaded_skills.length
                    ? ` · ${memoryNames(hostRunRecovery.session_index.loaded_skills.slice(0, 2))}`
                    : ""}
                </p>
                <p>
                  Knowledge {hostRunRecovery.session_index.recommended_knowledge.length} {L("推荐", "recommended")} /{" "}
                  {hostRunRecovery.session_index.loaded_knowledge.length} {L("已加载", "loaded")}
                  {hostRunRecovery.session_index.loaded_knowledge.length
                    ? ` · ${memoryNames(hostRunRecovery.session_index.loaded_knowledge.slice(0, 2))}`
                    : ""}
                </p>
                <Space className="host-recovery-actions" wrap>
                  <Input
                    value={recoveryCheckpointInput}
                    onChange={(event) => setRecoveryCheckpointInput(event.target.value)}
                    placeholder={L("latest 或 checkpoint-0001", "latest or checkpoint-0001")}
                    aria-label="Checkpoint"
                  />
                  <Button type="primary" onClick={() => runAction(prepareResumeHostRun, L("准备恢复失败", "Prepare resume failed"))}>
                    {L("准备恢复", "Prepare resume")}
                  </Button>
                  <Button
                    onClick={() => runAction(syncHostRunEvidence, L("同步 Host 证据失败", "Sync Host evidence failed"))}
                    disabled={!selectedHostRun?.log_artifact_uri}
                  >
                    {L("同步证据", "Sync evidence")}
                  </Button>
                  <Button
                    danger
                    onClick={() =>
                      selectedHostRunId && runAction(() => cancelHostRun(selectedHostRunId), L("取消 Host run 失败", "Cancel Host run failed"))
                    }
                    disabled={!selectedHostRun || TERMINAL_HOST_RUN_STATUSES.has(selectedHostRun.status)}
                  >
                    {L("取消运行", "Cancel run")}
                  </Button>
                </Space>
                <p className="muted">{L("输入 latest 会从最近 checkpoint 恢复，也可以从下方轨迹选择具体 checkpoint。", "Use latest to resume from the most recent checkpoint, or pick one from the trail below.")}</p>
              </div>

              <h3>{L("模型预算与路线", "LLM budget and routes")}</h3>
              <div className="compact-list">
                {hostRunRecovery.llm_usage?.routes?.length ? (
                  hostRunRecovery.llm_usage.routes.slice(-3).reverse().map((route: any, index: number) => (
                    <p key={`${String(route.timestamp || index)}-${String(route.label || "route")}`}>
                      <strong>{llmRouteLabel(route)}</strong>
                      <span>
                        {routeSourceLabel(String(route.source || "runtime"), L)} · {L("步骤", "step")} {String(route.step_index ?? "?")} ·{" "}
                        {route.fallback_used ? L("备用路线", "fallback") : L("主路线", "primary")}
                      </span>
                    </p>
                  ))
                ) : (
                  <Empty>{L("暂无模型路由记录。", "No LLM route telemetry yet.")}</Empty>
                )}
                {hostRunRecovery.llm_usage?.budget_events?.length ? (
                  <p className="muted">
                    {L("最近预算事件：", "Latest budget event: ")}
                    {compact(
                      String(
                        hostRunRecovery.llm_usage.budget_events[hostRunRecovery.llm_usage.budget_events.length - 1]?.reason ||
                          hostRunRecovery.llm_usage.budget_events[hostRunRecovery.llm_usage.budget_events.length - 1]?.type ||
                          "",
                      ),
                      160,
                    )}
                  </p>
                ) : null}
              </div>

              <h3>{L("Checkpoint 轨迹", "Checkpoint trail")}</h3>
              <div className="table-shell compact-table">
                <table>
                  <thead>
                    <tr>
                      <th>{L("检查点", "Checkpoint")}</th>
                      <th>{L("阶段 / 步骤", "Phase / step")}</th>
                      <th>{L("待处理", "Pending")}</th>
                      <th>{L("创建时间", "Created")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {hostRunRecovery.checkpoint_summaries.length ? (
                      hostRunRecovery.checkpoint_summaries.slice(-6).map((checkpoint: any) => (
                        <tr key={checkpoint.checkpoint_id} className={checkpoint.is_latest ? "row-selected" : ""}>
                          <td>
                            <strong>{checkpoint.checkpoint_id}</strong>
                            {checkpoint.is_latest && <Badge tone="ready">{L("最新", "latest")}</Badge>}
                            <div>
                              <Button size="small" onClick={() => setRecoveryCheckpointInput(checkpoint.checkpoint_id)}>
                                {L("使用", "Use")}
                              </Button>
                            </div>
                          </td>
                          <td>
                            {hostPhaseLabel(checkpoint.phase, L)} / {L("步骤", "step")} {checkpoint.step_index}
                            <div className="muted">{hostEventLabel(checkpoint.event || "checkpoint", L)}</div>
                          </td>
                          <td>{checkpoint.pending_actions.map((action: string) => controlActionLabel(action, L)).join(", ") || "-"}</td>
                          <td>{compact(checkpoint.created_at, 18)}</td>
                        </tr>
                      ))
                    ) : (
                      <tr>
                        <td colSpan={4}>{L("暂无 checkpoint。", "No checkpoints captured yet.")}</td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>

              <h3>{L("最近对话与事件", "Transcript tail")}</h3>
              <div className="compact-list">
                {hostRunRecovery.transcript_tail.length ? (
                  hostRunRecovery.transcript_tail.slice(-6).reverse().map((entry: any) => (
                    <p key={`${entry.timestamp}-${entry.event_type}`}>
                      <strong>{hostEventLabel(entry.event_type, L)}</strong> {hostPhaseLabel(entry.phase, L)} / {L("步骤", "step")} {entry.step_index ?? "?"}
                      <span>{compact(entry.summary, 132)}</span>
                    </p>
                  ))
                ) : (
                  <Empty>{L("暂无最近事件。", "No transcript tail yet.")}</Empty>
                )}
              </div>
            </>
          ) : (
            <Empty>{recoveryNotice}</Empty>
          )}
        </AdvancedSection>
  );
}

function hostNextActionTitle(
  state: {
    selectedHostRun: any;
    hostStageState: any;
    hostModelReady: boolean;
    hasPendingGate: boolean;
    proofLoopTasks: any[];
  },
  L: (zh: string, en: string) => string,
): string {
  if (!state.selectedHostRun) return L("先选择或创建 Host run", "Select or create a Host run");
  if (!state.hostModelReady) return L("先配置 Host Agent 模型", "Configure the Host Agent model");
  if (!state.hostStageState) return L("加载 Host 阶段状态", "Load Host stage state");
  if (state.selectedHostRun.status === "prepared") return L("确认并启动 Host Agent", "Review and start Host Agent");
  if (state.hasPendingGate) return L("处理人工确认", "Handle operator approval");
  if (!state.proofLoopTasks.length) return L("生成 proof-loop 任务", "Materialize proof-loop tasks");
  const status = String(state.hostStageState.state?.status || "").toLowerCase();
  if (status === "completed" || status === "succeeded") return L("查看证据与报告", "Review evidence and report");
  if (status === "blocked") return L("查看阻塞并修复", "Review blocker and repair");
  return L("推进 Host Agent", "Run the Host Agent");
}

function hostNextActionHint(
  state: {
    selectedHostRun: any;
    hostStageState: any;
    hostModelReady: boolean;
    hasPendingGate: boolean;
    currentNextAction: string;
    proofLoopTasks: any[];
  },
  L: (zh: string, en: string) => string,
): string {
  if (!state.selectedHostRun) {
    return L("从 Stage 1 资产页创建 Host run，或在下方列表选择一个已准备的 run。", "Create a Host run from Stage 1 assets or select a prepared run below.");
  }
  if (!state.hostModelReady) {
    return L("模型未配置时仍可审查交接包和证据，但不建议启动真实 Agent 推进。", "You can inspect handoff/evidence without a model, but real Agent execution should wait for configuration.");
  }
  if (!state.hostStageState) {
    return L("先刷新阶段状态，系统会加载 LangGraph proof-loop、checkpoint、Evidence 和待确认项。", "Reload the stage to load LangGraph proof-loop, checkpoints, evidence and pending gates.");
  }
  if (state.selectedHostRun.status === "prepared") {
    return L("确认目标、模型、风险模式和 Handoff 后启动隔离的 Host Runtime。", "Review target, model, risk mode and handoff before starting the isolated Host Runtime.");
  }
  if (state.hasPendingGate) {
    return L("确认 Agent 请求的动作、目标和风险后再批准继续；拒绝或分叉可在任务中心处理。", "Review the requested action, target and risk before approval; reject or fork from the Task Center.");
  }
  if (!state.proofLoopTasks.length) {
    return L("将 Host handoff 转换为可恢复、可观察的 proof-loop 节点任务。", "Convert the Host handoff into recoverable and observable proof-loop node tasks.");
  }
  return compact(
    state.currentNextAction ||
      L("继续由 Supervisor 根据状态、证据、Knowledge、Skills 和工具观察推进下一步。", "Let the Supervisor continue from state, evidence, Knowledge, Skills and tool observations."),
    210,
  );
}

function hostFailureSummary(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const raw = String(value || "").trim();
  const normalized = raw.toLowerCase();
  if (normalized.includes("all llm provider routes failed") || normalized.includes("provider routes failed")) {
    return L(
      "所有模型路线均不可用。请检查 API Key、模型名、网络连接和备用模型配置后重新创建运行。",
      "All model routes were unavailable. Check the API key, model name, network connectivity and fallback routes before creating a new run.",
    );
  }
  if (normalized.includes("dependency") || normalized.includes("not found")) {
    return L("Host 运行缺少依赖或工具。请先完成 Kali 工具环境检查。", "The Host run is missing a dependency or tool. Complete the Kali tool readiness check first.");
  }
  if (normalized.includes("timeout") || normalized.includes("unreachable")) {
    return L("Host 运行未能连接所需服务。请检查目标、网络和本地服务后重试。", "The Host run could not reach a required service. Check the target, network and local services before retrying.");
  }
  return raw || L("进程异常退出，请查看技术详情和恢复建议。", "The process exited unexpectedly. Review the technical detail and recovery guidance.");
}

function hostStatusLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const normalized = String(value || "unknown").toLowerCase();
  const labels: Record<string, [string, string]> = {
    unknown: ["未知", "unknown"],
    planned: ["已规划", "planned"],
    ready: ["就绪", "ready"],
    running: ["运行中", "running"],
    waiting_user: ["等待用户", "waiting user"],
    blocked: ["阻塞", "blocked"],
    completed: ["完成", "completed"],
    succeeded: ["成功", "succeeded"],
    failed: ["失败", "failed"],
    cancelled: ["已取消", "cancelled"],
    interrupted: ["已中断", "interrupted"],
    not_loaded: ["未加载", "not loaded"],
    prepared: ["已准备", "prepared"],
    materialized: ["已生成", "materialized"],
    untracked: ["未跟踪", "untracked"],
  };
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : normalized.replace(/_/g, " ");
}

function reasoningPatternLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, [string, string]> = {
    context_assembly: ["上下文组装", "context assembly"],
    react: ["ReAct", "ReAct"],
    plan_execute: ["计划执行", "plan-execute"],
    plan_and_execute: ["计划执行", "plan-and-execute"],
    rag_augmented_planning: ["RAG 增强规划", "RAG-augmented planning"],
    reflection: ["反思修复", "reflection"],
    evidence_judge: ["证据裁判", "evidence judge"],
    tool_loop: ["工具反馈循环", "tool loop"],
    knowledge_grounding: ["Knowledge 约束", "knowledge grounding"],
    skill_guided: ["Skill 引导", "skill-guided"],
    safe_validation: ["安全验证", "safe validation"],
    strategy_comparison: ["策略比较", "strategy comparison"],
    human_in_the_loop: ["人工确认", "human-in-the-loop"],
    checkpoint_before_action: ["动作前 Checkpoint", "checkpoint before action"],
    proof_loop: ["证明闭环", "proof loop"],
    feedback_control_validation: ["反馈型控制验证", "feedback control validation"],
  };
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : value || "-";
}

function stageLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, [string, string]> = {
    web_asset: ["Stage 1 资产", "Stage 1 asset"],
    host_pentest: ["Stage 2 Host", "Stage 2 Host"],
    report: ["报告", "report"],
    host_report_recovery: ["Host 报告恢复", "Host report recovery"],
    knowledge: ["Knowledge", "Knowledge"],
  };
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : value || "-";
}

function budgetStatusLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const normalized = String(value || "untracked").toLowerCase();
  const labels: Record<string, [string, string]> = {
    ok: ["正常", "ok"],
    ready: ["正常", "ready"],
    warning: ["需关注", "warning"],
    exhausted: ["已耗尽", "exhausted"],
    blocked: ["阻塞", "blocked"],
    untracked: ["未跟踪", "untracked"],
  };
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : normalized.replace(/_/g, " ");
}

function controlActionLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, [string, string]> = {
    "": ["暂无控制动作", "no control action"],
    pause: ["暂停", "pause"],
    paused: ["已暂停", "paused"],
    continue: ["继续", "continue"],
    resumed: ["已恢复", "resumed"],
    cancel: ["取消", "cancel"],
    cancelled: ["已取消", "cancelled"],
    fork: ["分叉", "fork"],
    checkpoint: ["Checkpoint", "checkpoint"],
    approve: ["批准", "approve"],
    approved: ["已批准", "approved"],
    reject: ["拒绝", "reject"],
    rejected: ["已拒绝", "rejected"],
  };
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : value || L("暂无控制动作", "no control action");
}

function hostGateLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, [string, string]> = {
    host_runtime_start: ["启动 Host Agent", "Start Host Agent"],
    host_high_risk_action: ["高风险动作确认", "High-risk action approval"],
    host_checkpoint_resume: ["从 checkpoint 恢复", "Resume from checkpoint"],
    l4_control_validation: ["L4 控制验证确认", "L4 control validation"],
    l5_impact_validation: ["L5 影响验证确认", "L5 impact validation"],
  };
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : normalized.replace(/_/g, " ") || "-";
}

function routeSourceLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, [string, string]> = {
    runtime: ["运行时", "runtime"],
    role_profile: ["角色路线", "role profile"],
    default_provider: ["默认模型", "default provider"],
    fallback: ["备用路线", "fallback"],
  };
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : value || "-";
}

function hostPhaseLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, [string, string]> = {
    idle: ["空闲", "idle"],
    host_context_bootstrap: ["Host 上下文启动", "Host context bootstrap"],
    l1_service_recheck: ["L1 服务复核", "L1 service recheck"],
    l2_hypothesis_generation: ["L2 漏洞假设", "L2 hypothesis generation"],
    l3_safe_validation: ["L3 安全验证", "L3 safe validation"],
    poc_strategy_selection: ["PoC 策略选择", "PoC strategy selection"],
    host_high_risk_gate: ["高风险确认", "High-risk gate"],
    command_primitive_verification: ["Command Primitive 验证", "Command Primitive verification"],
    l4_control_validation: ["L4 控制验证", "L4 control validation"],
    l5_impact_validation: ["L5 影响验证", "L5 impact validation"],
    prepare_context: ["准备 Host 上下文", "prepare Host context"],
    service_review: ["端口与服务复核", "service review"],
    hypothesis: ["漏洞假设", "hypothesis"],
    safe_validation: ["安全验证", "safe validation"],
    poc_strategy: ["PoC 策略", "PoC strategy"],
    high_risk_gate: ["高风险确认", "high-risk gate"],
    command_primitive: ["Command Primitive", "Command Primitive"],
    l4_l5: ["L4/L5 证明", "L4/L5 proof"],
    report: ["报告", "report"],
    node: ["阶段节点", "stage node"],
  };
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : normalized.replace(/_/g, " ") || "-";
}

function hostNextActionSummary(value: string | null | undefined, nodeId: string | null | undefined, L: (zh: string, en: string) => string): string {
  const text = String(value || "");
  const normalized = text.toLowerCase();
  if (normalized.includes("continue host stage node")) {
    return L(
      `继续推进「${hostPhaseLabel(nodeId, L)}」，并携带 Knowledge、Skill 和目标绑定证据。`,
      `Continue ${hostPhaseLabel(nodeId, L)} with Knowledge, Skills and target-bound evidence.`,
    );
  }
  if (normalized.includes("start or resume the host runtime")) {
    return L("请先确认启动或继续 Host runtime。", "Confirm starting or resuming the Host runtime first.");
  }
  if (normalized.includes("keep this node planned until prerequisite")) {
    return L("等待前置阶段事实和证据满足后再推进。", "Keep planned until prerequisite facts and evidence are available.");
  }
  if (normalized.includes("ask the operator to approve")) {
    return L("需要用户审核动作、目标和风险后再继续。", "Ask the operator to review the action, target and risk before continuing.");
  }
  return compact(text, 150);
}

function hostEventLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, [string, string]> = {
    message: ["消息", "message"],
    tool_call: ["工具调用", "tool call"],
    evidence: ["证据", "evidence"],
    checkpoint: ["Checkpoint", "checkpoint"],
    human_gate: ["人工确认", "human gate"],
    resume: ["恢复", "resume"],
    report: ["报告", "report"],
  };
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : normalized.replace(/_/g, " ") || "-";
}
