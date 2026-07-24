import { Badge, Empty, Panel } from "./ui";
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
    materializeSelectedHostStage,
    runSelectedHostStageCoordinator,
    selectedHostActionGateIds,
    handoffPreview,
    hostRuns,
    selectedHostRunId,
    setSelectedHostRunId,
    startHostRun,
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
  } = props;

  const numberValue = (value: unknown, fallback = 0): number => {
    if (typeof value === "number" && Number.isFinite(value)) return value;
    if (typeof value === "string" && value.trim()) {
      const parsed = Number.parseInt(value, 10);
      return Number.isFinite(parsed) ? parsed : fallback;
    }
    return fallback;
  };

  return (
        <Panel title={L("证据与 Host runs", "Evidence & Host runs")} eyebrow={L("第二阶段深测", "Stage 2")} span="span-6">
          {!hostModelReady && (
            <div className="warning-box">
              Configure the Host Pentest Agent model profile before starting real Host Agent runs. Prepared runs remain reviewable.
            </div>
          )}
          {selectedSkillRefs.length > 0 && (
            <p className="muted">Selected Skill refs for next handoff: {selectedSkillRefs.join(", ")}</p>
          )}
          <p className="muted">
            Recovery focus: {selectedHostRun ? `${selectedHostRun.run_id} · ${hostRunTargetLabel(selectedHostRun)}` : recoveryNotice}
          </p>
          {selectedHostRun ? (
            <div className="callout">
              <div className="worker-report-head">
                <strong>Host LangGraph proof-loop</strong>
                <Badge tone={hostStageState?.state.status === "running" ? "ok" : hostStageState?.state.status === "blocked" ? "warn" : "neutral"}>
                  {hostStageState?.state.status || "not loaded"}
                </Badge>
              </div>
              {hostStageState ? (
                <>
                  <p className="muted">
                    {hostStageState.state.phase} / {hostStageState.graph.nodes.length} node(s) /{" "}
                    {hostStageState.state.evidence_refs.length} evidence / {hostStageState.state.skill_refs.length} skills /{" "}
                    {hostStageState.state.knowledge_refs.length} knowledge
                  </p>
                  {(() => {
                    const metrics = hostStageState.state.metrics || {};
                    const metadata = hostStageState.state.metadata || {};
                    const latestTurn = String(metadata.latest_tool_loop_turn_id || "");
                    const latestNode = String(metadata.latest_tool_loop_node || "");
                    return (
                      <div className="summary-strip">
                        <span>{numberValue(metrics.tool_loop_turn_count)} tool-loop turn(s)</span>
                        <span>{numberValue(metrics.projected_tool_loop_turn_count)} coordinator projection</span>
                        <span>{numberValue(metrics.real_tool_loop_turn_count)} real worker</span>
                        <span>{hostStageState.state.checkpoint_refs.length} checkpoint</span>
                        <span>{hostStageState.state.resume_plan_refs.length} resume plan</span>
                        <span>{hostStageState.state.failure_attribution_refs.length} failure ref</span>
                        {latestNode ? <span>latest {latestNode}</span> : null}
                        {latestTurn ? <span>turn {compact(latestTurn, 18)}</span> : null}
                        {metadata.latest_tool_loop_projection ? <Badge tone="neutral">projection</Badge> : null}
                      </div>
                    );
                  })()}
                  <p className="muted">{compact(hostStageState.state.next_action, 180)}</p>
                  {hostStageState.state.pending_gate_ids.length ? (
                    <p className="muted">Pending gates: {hostStageState.state.pending_gate_ids.join(", ")}</p>
                  ) : null}
                  {hostStageState.node_tasks.length ? (
                    <div className="worker-report-grid">
                      {hostStageState.node_tasks.slice(0, 6).map((task: any) => (
                        <div className="worker-report" key={task.task_id}>
                          <div className="worker-report-head">
                            <strong>{compact(task.node_id, 34)}</strong>
                            <Badge tone={runtimeTaskTone(task.status)}>{task.status}</Badge>
                          </div>
                          <p className="muted">
                            {task.requires_explicit_host_runtime_start
                              ? "Start gate · "
                              : task.requires_human_gate
                                ? "Human gate · "
                                : ""}
                            {compact(task.next_action, 140)}
                          </p>
                          {task.reasoning_patterns.length || task.tool_intent_count || task.resource_read_intent_count ? (
                            <p className="muted">
                              Agent {task.reasoning_patterns.slice(0, 3).join(" + ") || "planned"} · tools{" "}
                              {task.tool_intent_count} · resources {task.resource_read_intent_count}
                            </p>
                          ) : null}
                          <button
                            className="ghost"
                            onClick={() =>
                              runAction(
                                () => loadRuntimeTaskExecutionEnvelope(task.task_id),
                                "Load Host Agent execution envelope failed",
                              )
                            }
                          >
                            Load Agent envelope
                          </button>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="muted">Host proof-loop tasks are not materialized yet.</p>
                  )}
                </>
              ) : (
                <p className="muted">Select a Host run to load its framework stage state.</p>
              )}
              {lastHostStageMaterialize?.run_id === selectedHostRun.run_id ? (
                <p className="muted">
                  Last materialize: {lastHostStageMaterialize.created_task_ids.length} created /{" "}
                  {lastHostStageMaterialize.reused_task_ids.length} reused
                  {lastHostStageMaterialize.host_stage_context_file
                    ? ` · sidecar ${lastHostStageMaterialize.host_stage_context_file}`
                    : ""}
                </p>
              ) : null}
              {lastRuntimeTaskExecutionEnvelope?.host_run_id === selectedHostRun.run_id ? (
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
                          <strong>Agent execution envelope</strong>
                          <Badge tone="neutral">{String(envelope.node_id || "node")}</Badge>
                        </div>
                        <p className="muted">
                          {patterns.join(" + ") || "planned"} · tools {toolIntents.length} · resources {resourceReads.length} · ctx{" "}
                          {compact(lastRuntimeTaskExecutionEnvelope.context_fingerprint, 16)}
                        </p>
                        {toolIntents.length ? (
                          <p className="muted">
                            Tool intents:{" "}
                            {toolIntents
                              .map((tool: any) => `${String(tool.tool_id || "-")}${Boolean(tool.requires_human_gate) ? "(gate)" : ""}`)
                              .join(", ")}
                          </p>
                        ) : null}
                        {resourceReads.length ? (
                          <p className="muted">
                            Resource reads:{" "}
                            {resourceReads
                              .map((resource: any) => `${String(resource.mode || "head")}:${compact(resource.uri, 48)}`)
                              .join(", ")}
                          </p>
                        ) : null}
                        {criteria.length ? <p className="muted">Success: {criteria.map((item: any) => compact(item, 120)).join(" · ")}</p> : null}
                        {requirements.length ? (
                          <p className="muted">Evidence: {requirements.map((item: any) => compact(item, 120)).join(" · ")}</p>
                        ) : null}
                      </>
                    );
                  })()}
                </div>
              ) : null}
              {lastHostStageRun?.run_id === selectedHostRun.run_id ? (
                <div className="worker-report">
                  <div className="worker-report-head">
                    <strong>Last coordinator run</strong>
                    <Badge tone={lastHostStageRun.status === "completed" ? "ok" : lastHostStageRun.status === "failed" ? "bad" : "warn"}>
                      {lastHostStageRun.backend} / {lastHostStageRun.status}
                    </Badge>
                  </div>
                  <p className="muted">
                    {lastHostStageRun.node_executions.length} node(s) executed
                    {typeof lastHostStageRun.metrics.entrypoint === "string"
                      ? ` · entry ${lastHostStageRun.metrics.entrypoint}`
                      : ""}
                  </p>
                  {lastHostStageRun.node_executions.slice(0, 5).map((execution: any) => (
                    <div className="compact-list-item" key={`${execution.node_id}:${execution.task_id || execution.status}`}>
                      <p className="muted">
                        {execution.node_id}: {execution.status} · {compact(execution.summary, 180)}
                      </p>
                      <p className="muted">
                        Agent {execution.reasoning_patterns.slice(0, 3).join(" + ") || "planned"} · tools{" "}
                        {execution.tool_intent_count} · resources {execution.resource_read_intent_count}
                        {execution.reflection_required ? " · reflection" : ""}
                        {execution.judge_required ? " · judge" : ""}
                      </p>
                    </div>
                  ))}
                  {lastHostStageRun.notes.length ? <p className="muted">{compact(lastHostStageRun.notes.join(" "), 220)}</p> : null}
                </div>
              ) : null}
              <div className="button-row">
                <button onClick={() => runAction(() => loadHostRunRecovery(currentEngagementId, selectedHostRun.run_id), "Load Host stage failed")}>
                  Reload Host stage
                </button>
                <button className="primary" onClick={() => runAction(materializeSelectedHostStage, "Materialize Host stage failed")}>
                  Materialize Host proof-loop tasks
                </button>
                <button onClick={() => runAction(runSelectedHostStageCoordinator, "Run Host stage coordinator failed")}>
                  Run Host stage coordinator
                </button>
                <button
                  disabled={!selectedHostActionGateIds.length}
                  onClick={() =>
                    runAction(
                      () => runSelectedHostStageCoordinator({ approvedGateIds: selectedHostActionGateIds }),
                      "Approve Host stage gate failed",
                    )
                  }
                >
                  Approve pending gate + continue
                </button>
              </div>
            </div>
          ) : null}
          <pre className="json-view">{handoffPreview}</pre>
          <h3>Host runs</h3>
          <div className="table-shell compact-table">
            <table>
              <thead>
                <tr>
                  <th>Run</th>
                  <th>Status</th>
                  <th>Target</th>
                  <th>Inspect</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {hostRuns.length ? (
                  hostRuns.map((run: any) => (
                    <tr key={run.run_id} className={run.run_id === selectedHostRunId ? "row-selected" : ""}>
                      <td>{run.run_id}</td>
                      <td><Badge tone={run.status}>{run.status}</Badge></td>
                      <td>{run.handoff?.target?.host || run.handoff?.target?.ip || run.handoff?.target?.url || "-"}</td>
                      <td>
                        <button className="mini" onClick={() => setSelectedHostRunId(run.run_id)}>
                          {run.run_id === selectedHostRunId ? "Selected" : "Inspect"}
                        </button>
                      </td>
                      <td>
                        <button
                          className="mini"
                          disabled={run.status !== "prepared" || !hostModelReady}
                          onClick={() => runAction(() => startHostRun(run.run_id), "Start Host run failed")}
                        >
                          Start
                        </button>
                        <button
                          className="mini danger"
                          disabled={TERMINAL_HOST_RUN_STATUSES.has(run.status)}
                          onClick={() => runAction(() => cancelHostRun(run.run_id), "Cancel Host run failed")}
                        >
                          Cancel
                        </button>
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={5}>No Host run prepared.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          <h3>Evidence refs</h3>
          <div className="summary-strip">
            <span>{evidenceCounts.web_asset || 0} Stage 1</span>
            <span>{evidenceCounts.host_pentest || 0} Stage 2</span>
            <span>{evidenceRefs.length} total</span>
          </div>
          <div className="compact-list">
            {evidenceRefs.slice(0, 6).map((ref: any) => (
              <p key={ref.evidence_id}>
                <strong>{ref.evidence_id}</strong> {ref.stage}/{ref.evidence_type} on {targetLabel(ref.target_binding)}
              </p>
            ))}
            {!evidenceRefs.length && <Empty>No evidence refs yet.</Empty>}
          </div>

          <h3>Host evidence syncs</h3>
          <div className="summary-strip">
            <span>{hostEvidenceSyncs.length} sync package(s)</span>
            <span>{hostEvidenceSyncs.reduce((count: number, sync: any) => count + sync.evidence_ref_count, 0)} evidence refs</span>
            <span>{hostEvidenceSyncs.reduce((count: number, sync: any) => count + sync.artifact_count, 0)} artifacts</span>
            <span>{new Set(hostEvidenceSyncs.map((sync: any) => sync.run_id)).size} run(s)</span>
          </div>
          {selectedHostEvidenceSyncRecord ? (
            <div className="callout">
              <p>
                <strong>{selectedHostEvidenceSyncRecord.sync_id}</strong> / {selectedHostEvidenceSyncRecord.run_id}
                {selectedHostEvidenceSyncRecord.sync_id === latestHostEvidenceSync?.sync_id && <Badge tone="ready">latest</Badge>}
                {selectedHostEvidenceSyncRecord.sync_id === selectedHostEvidenceSyncId && <Badge tone="ok">inspecting</Badge>}
              </p>
              <p>
                Event{" "}
                {selectedHostEvidenceSyncDetail?.event.event_id
                  ? compact(selectedHostEvidenceSyncDetail.event.event_id, 26)
                  : "loading lineage"}{" "}
                / {selectedHostEvidenceSyncDetail?.event.event_type || "sync event"} /{" "}
                {selectedHostEvidenceSyncDetail ? compact(selectedHostEvidenceSyncDetail.event.created_at, 18) : "-"}
              </p>
              <p>
                Run dir {compact(selectedHostEvidenceSyncRecord.run_dir, 72)} / session{" "}
                {selectedHostEvidenceSyncRecord.session_available
                  ? compact(selectedHostEvidenceSyncRecord.session_dir || "-", 72)
                  : "missing"}
              </p>
              <p>
                Latest recap{" "}
                {compact(selectedHostEvidenceSyncRecord.latest_recap_headline || selectedHostEvidenceSyncRecord.latest_checkpoint || "-", 72)} /{" "}
                {selectedHostEvidenceSyncRecord.evidence_ref_count} evidence ref(s)
              </p>
              <p>
                Artifacts {selectedHostEvidenceSyncRecord.artifact_count} / {selectedHostEvidenceSyncRecord.raw_artifact_count} raw /{" "}
                {selectedHostEvidenceSyncRecord.support_artifact_count} support
                {Object.keys(selectedHostEvidenceArtifactCounts).length
                  ? ` / ${Object.entries(selectedHostEvidenceArtifactCounts)
                      .map(([kind, count]) => `${kind}:${count}`)
                      .join(", ")}`
                  : ""}
              </p>
              <p>{selectedHostEvidenceSyncRecord.warnings.length ? selectedHostEvidenceSyncRecord.warnings.join(" / ") : "No sync warnings."}</p>
              <div className="button-row">
                <input
                  value={hostEvidenceArtifactSearch}
                  onChange={(event) => setHostEvidenceArtifactSearch(event.target.value)}
                  placeholder="Filter artifact path, hash, tool, stream"
                  aria-label="Artifact filter"
                />
                <select
                  value={hostEvidenceArtifactScope}
                  onChange={(event) => setHostEvidenceArtifactScope(event.target.value as "all" | "raw" | "support")}
                  aria-label="Artifact scope"
                >
                  <option value="all">All artifacts</option>
                  <option value="raw">Raw only</option>
                  <option value="support">Support only</option>
                </select>
              </div>
              {selectedHostEvidenceArtifacts.length > 0 ? (
                <div className="table-shell compact-table">
                  <table>
                    <thead>
                      <tr>
                        <th>Kind</th>
                        <th>Artifact</th>
                        <th>Type</th>
                        <th>Observed</th>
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
                <Empty>No artifact summaries match the current filter.</Empty>
              )}
              <h4>Sync evidence refs</h4>
              <div className="summary-strip">
                <span>{selectedHostEvidenceSyncRecord.evidence_ref_count} ref(s)</span>
                <span>{selectedHostEvidenceArtifactRefs.web_asset || 0} Stage 1</span>
                <span>{selectedHostEvidenceArtifactRefs.host_pentest || 0} Stage 2</span>
              </div>
              {selectedHostEvidenceSyncRecord.evidence_refs.length > 0 ? (
                <div className="table-shell compact-table">
                  <table>
                    <thead>
                      <tr>
                        <th>Stage</th>
                        <th>Target</th>
                        <th>Evidence</th>
                        <th>Artifact</th>
                      </tr>
                    </thead>
                    <tbody>
                      {selectedHostEvidenceSyncRecord.evidence_refs.slice(0, 6).map((ref: any) => (
                        <tr key={ref.evidence_id}>
                          <td>{ref.stage}</td>
                          <td>{targetLabel(ref.target_binding)}</td>
                          <td>
                            <div>{ref.evidence_type}</div>
                            <div className="muted">
                              {ref.artifact_hash ? compact(ref.artifact_hash, 38) : "-"} / confidence {ref.confidence.toFixed(2)}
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
                <Empty>No sync evidence refs recorded yet.</Empty>
              )}
              {selectedHostEvidenceRecovery ? (
                <>
                  <h4>Recovery capsule</h4>
                  <div className="summary-strip">
                    <span>{selectedHostEvidenceRecovery.session_index.latest_phase || selectedHostEvidenceRecovery.flow.latest_phase || "idle"}</span>
                    <span>step {selectedHostEvidenceRecovery.session_index.latest_step_index || selectedHostEvidenceRecovery.flow.latest_step_index || 0}</span>
                    <span>{selectedHostEvidenceRecovery.session_index.checkpoint_count || selectedHostEvidenceRecovery.flow.checkpoint_count || 0} checkpoint(s)</span>
                    <span>{selectedHostEvidenceRecovery.session_index.resume_ready ? "resume ready" : "not ready"}</span>
                    <span>{selectedHostEvidenceRecovery.session_index.source_run_id ? `fork ${compact(selectedHostEvidenceRecovery.session_index.source_run_id, 18)}` : "no fork"}</span>
                  </div>
                  <div className="table-shell compact-table">
                    <table>
                      <thead>
                        <tr>
                          <th>Checkpoint</th>
                          <th>Phase / step</th>
                          <th>Pending</th>
                          <th>Created</th>
                        </tr>
                      </thead>
                      <tbody>
                        {selectedHostEvidenceRecovery.checkpoint_summaries.length ? (
                          selectedHostEvidenceRecovery.checkpoint_summaries.slice(-4).map((checkpoint: any) => (
                            <tr key={`${selectedHostEvidenceRecovery.run_id}-${checkpoint.checkpoint_id}`}>
                              <td>
                                <strong>{checkpoint.checkpoint_id}</strong>
                                {checkpoint.is_latest && <Badge tone="ready">latest</Badge>}
                              </td>
                              <td>
                                {checkpoint.phase || "-"} / step {checkpoint.step_index}
                                <div className="muted">{checkpoint.event || "checkpoint"}</div>
                              </td>
                              <td>{checkpoint.pending_actions.join(", ") || "-"}</td>
                              <td>{compact(checkpoint.created_at, 18)}</td>
                            </tr>
                          ))
                        ) : (
                          <tr>
                            <td colSpan={4}>No checkpoint trail recorded yet.</td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>
                  <div className="table-shell compact-table">
                    <table>
                      <thead>
                        <tr>
                          <th>Timestamp</th>
                          <th>Event</th>
                          <th>Summary</th>
                        </tr>
                      </thead>
                      <tbody>
                        {selectedHostEvidenceRecovery.transcript_tail.length ? (
                          selectedHostEvidenceRecovery.transcript_tail.slice(-6).map((entry: any) => (
                            <tr key={`${selectedHostEvidenceRecovery.run_id}-${entry.timestamp}-${entry.event_type}-${entry.summary}`}>
                              <td>{compact(entry.timestamp, 18)}</td>
                              <td>
                                {entry.event_type}
                                <div className="muted">
                                  {entry.phase || "-"} / step {entry.step_index ?? "-"}
                                </div>
                              </td>
                              <td>{compact(entry.summary, 96)}</td>
                            </tr>
                          ))
                        ) : (
                          <tr>
                            <td colSpan={3}>No transcript tail available.</td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>
                </>
              ) : (
                <Empty>Recovery capsule not loaded yet.</Empty>
              )}
            </div>
          ) : (
            <Empty>No Host evidence syncs yet.</Empty>
          )}
          <p className="muted">
            {selectedHostRunId
              ? `Filtered to run ${selectedHostRunId}. Inspect another Host run to switch the view.`
              : "Showing all synced Host evidence packages, newest first."}
          </p>
          <div className="table-shell compact-table">
            <table>
              <thead>
                <tr>
                  <th>Sync</th>
                  <th>Run / synced</th>
                  <th>Refs</th>
                  <th>Artifacts</th>
                  <th>Snapshot</th>
                  <th>Recap / warnings</th>
                </tr>
              </thead>
              <tbody>
                {hostEvidenceSyncsForSelectedRun.map((sync: any) => (
                  <tr key={sync.sync_id} className={sync.sync_id === selectedHostEvidenceSync?.sync_id ? "row-selected" : ""}>
                    <td>
                      <strong>{sync.sync_id}</strong>
                      {sync.run_id === selectedHostRunId && <Badge tone="ready">selected run</Badge>}
                      {sync.sync_id === selectedHostEvidenceSyncId && <Badge tone="ok">inspecting</Badge>}
                      <div>
                        <button className="mini" onClick={() => setSelectedHostEvidenceSyncId(sync.sync_id)}>
                          Inspect
                        </button>
                      </div>
                    </td>
                    <td>
                      {sync.run_id}
                      <div className="muted">{compact(sync.synced_at, 18)}</div>
                    </td>
                    <td>{sync.evidence_ref_count}</td>
                    <td>
                      {sync.artifact_count}
                      <div className="muted">{sync.raw_artifact_count} raw / {sync.support_artifact_count} support</div>
                    </td>
                    <td>
                      <Badge tone={sync.snapshot_ok ? "ok" : "warn"}>{sync.snapshot_ok ? "snapshot ok" : "snapshot warn"}</Badge>
                    </td>
                    <td>
                      <div>{compact(sync.latest_recap_headline || sync.latest_checkpoint || "-", 48)}</div>
                      <div className="muted">{sync.warnings.length ? sync.warnings.join(" / ") : "No warnings."}</div>
                    </td>
                  </tr>
                ))}
                {!hostEvidenceSyncsForSelectedRun.length && (
                  <tr>
                    <td colSpan={6}>No Host evidence syncs recorded yet.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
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
        <Panel title={L("运行恢复", "Run Recovery")} eyebrow={L("Checkpoint 与分叉视图", "Checkpoint and fork view")} span="span-6">
          {hostRunRecovery ? (
            <>
              <div className="summary-strip">
                <span>{hostRunRecovery.session_index.latest_phase || hostRunRecovery.flow.latest_phase || "idle"}</span>
                <span>step {hostRunRecovery.session_index.latest_step_index || hostRunRecovery.flow.latest_step_index || 0}</span>
                <span>{hostRunRecovery.session_index.checkpoint_count || hostRunRecovery.flow.checkpoint_count || 0} checkpoint(s)</span>
                <span>{hostRunRecovery.flow.resume_count || 0} resume(s)</span>
                <span>{hostRunRecovery.session_index.resume_ready ? "resume ready" : "not ready"}</span>
                <span>{hostRunRecovery.session_index.source_run_id ? `fork ${compact(hostRunRecovery.session_index.source_run_id, 18)}` : "no fork"}</span>
              </div>
              <div className="callout">
                <p>
                  <strong>{hostRunRecovery.host_run.run_id}</strong> · {hostRunTargetLabel(hostRunRecovery.host_run)}
                </p>
                <p>
                  Model {hostRunRecovery.session_index.llm_provider || "-"} / {hostRunRecovery.session_index.llm_model || "-"} ·{" "}
                  {hostRunRecovery.session_index.last_control_action || "no control action"}{" "}
                  {hostRunRecovery.session_index.last_control_reason ? ` · ${hostRunRecovery.session_index.last_control_reason}` : ""}
                </p>
                <p>
                  LLM usage {tokenText(hostRunRecovery.llm_usage?.totals?.total_tokens)} tokens ·{" "}
                  <Badge tone={llmBudgetTone(String(hostRunRecovery.llm_usage?.budget?.status || ""))}>
                    {String(hostRunRecovery.llm_usage?.budget?.status || "untracked")}
                  </Badge>{" "}
                  remaining {tokenText(hostRunRecovery.llm_usage?.budget?.remaining_tokens)} / limit{" "}
                  {tokenText(hostRunRecovery.llm_usage?.budget?.limit_tokens)}
                </p>
                <p>
                  Route {llmRouteLabel(hostRunRecovery.llm_usage?.last_route)}
                  {hostRunRecovery.llm_usage?.last_route?.fallback_used ? " · fallback used" : ""}
                  {hostRunRecovery.llm_usage?.last_route?.failure_count
                    ? ` · ${hostRunRecovery.llm_usage.last_route.failure_count} failed route(s)`
                    : ""}
                </p>
                <p>
                  Tool Runtime{" "}
                  {hostRunRecovery.tool_runtime_manifest?.available ? (
                    <>
                      {compact(hostRunRecovery.tool_runtime_manifest.runtime_model || "native", 36)}
                      {" · "}native {hostRunRecovery.tool_runtime_manifest.registered_native_tool_count}
                      {" / missing "}
                      {hostRunRecovery.tool_runtime_manifest.missing_native_tool_count}
                      {" / external MCP "}
                      {hostRunRecovery.tool_runtime_manifest.external_mcp_tool_count}
                    </>
                  ) : (
                    "manifest pending"
                  )}
                </p>
                {hostRunRecovery.tool_runtime_manifest?.top_native_tools?.length ? (
                  <p>
                    Native tools{" "}
                    {hostRunRecovery.tool_runtime_manifest.top_native_tools.slice(0, 5).map((tool: any) => (
                      <span className="badge" key={tool}>
                        {compact(tool, 24)}
                      </span>
                    ))}
                  </p>
                ) : null}
                {hostRunRecovery.tool_runtime_manifest?.warnings?.length ? (
                  <p className="muted">
                    Tool warnings: {hostRunRecovery.tool_runtime_manifest.warnings.slice(0, 2).join(" / ")}
                  </p>
                ) : null}
                <p>
                  Snapshot {hostRunRecovery.snapshot_check?.ok ? "ok" : "pending"}
                  {hostRunRecovery.snapshot_check?.reason ? ` · ${hostRunRecovery.snapshot_check.reason}` : ""}
                  {hostRunRecovery.latest_recap ? ` · recap ${compact(latestRecapHeadline(hostRunRecovery), 48) || "available"}` : ""}
                </p>
                <p>
                  Skills {hostRunRecovery.session_index.recommended_skills.length} recommended /{" "}
                  {hostRunRecovery.session_index.loaded_skills.length} loaded
                  {hostRunRecovery.session_index.loaded_skills.length
                    ? ` · ${memoryNames(hostRunRecovery.session_index.loaded_skills.slice(0, 2))}`
                    : ""}
                </p>
                <p>
                  Knowledge {hostRunRecovery.session_index.recommended_knowledge.length} recommended /{" "}
                  {hostRunRecovery.session_index.loaded_knowledge.length} loaded
                  {hostRunRecovery.session_index.loaded_knowledge.length
                    ? ` · ${memoryNames(hostRunRecovery.session_index.loaded_knowledge.slice(0, 2))}`
                    : ""}
                </p>
                <div className="button-row">
                  <input
                    value={recoveryCheckpointInput}
                    onChange={(event) => setRecoveryCheckpointInput(event.target.value)}
                    placeholder="latest or checkpoint-0001"
                    aria-label="Checkpoint"
                  />
                  <button className="primary" onClick={() => runAction(prepareResumeHostRun, "Prepare resume failed")}>
                    Prepare resume
                  </button>
                  <button
                    onClick={() => runAction(syncHostRunEvidence, "Sync Host evidence failed")}
                    disabled={!selectedHostRun?.log_artifact_uri}
                  >
                    Sync evidence
                  </button>
                  <button
                    className="danger"
                    onClick={() =>
                      selectedHostRunId && runAction(() => cancelHostRun(selectedHostRunId), "Cancel Host run failed")
                    }
                    disabled={!selectedHostRun || TERMINAL_HOST_RUN_STATUSES.has(selectedHostRun.status)}
                  >
                    Cancel run
                  </button>
                </div>
                <p className="muted">Use "latest" to resume from the most recent checkpoint, or pick one from the trail below.</p>
              </div>

              <h3>LLM budget and routes</h3>
              <div className="compact-list">
                {hostRunRecovery.llm_usage?.routes?.length ? (
                  hostRunRecovery.llm_usage.routes.slice(-3).reverse().map((route: any, index: number) => (
                    <p key={`${String(route.timestamp || index)}-${String(route.label || "route")}`}>
                      <strong>{llmRouteLabel(route)}</strong>
                      <span>
                        {String(route.source || "runtime")} · step {String(route.step_index ?? "?")} ·{" "}
                        {route.fallback_used ? "fallback" : "primary"}
                      </span>
                    </p>
                  ))
                ) : (
                  <Empty>No LLM route telemetry yet.</Empty>
                )}
                {hostRunRecovery.llm_usage?.budget_events?.length ? (
                  <p className="muted">
                    Latest budget event:{" "}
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

              <h3>Checkpoint trail</h3>
              <div className="table-shell compact-table">
                <table>
                  <thead>
                    <tr>
                      <th>Checkpoint</th>
                      <th>Phase / step</th>
                      <th>Pending</th>
                      <th>Created</th>
                    </tr>
                  </thead>
                  <tbody>
                    {hostRunRecovery.checkpoint_summaries.length ? (
                      hostRunRecovery.checkpoint_summaries.slice(-6).map((checkpoint: any) => (
                        <tr key={checkpoint.checkpoint_id} className={checkpoint.is_latest ? "row-selected" : ""}>
                          <td>
                            <strong>{checkpoint.checkpoint_id}</strong>
                            {checkpoint.is_latest && <Badge tone="ready">latest</Badge>}
                            <div>
                              <button className="mini" onClick={() => setRecoveryCheckpointInput(checkpoint.checkpoint_id)}>
                                Use
                              </button>
                            </div>
                          </td>
                          <td>
                            {checkpoint.phase || "-"} / step {checkpoint.step_index}
                            <div className="muted">{checkpoint.event || "checkpoint"}</div>
                          </td>
                          <td>{checkpoint.pending_actions.join(", ") || "-"}</td>
                          <td>{compact(checkpoint.created_at, 18)}</td>
                        </tr>
                      ))
                    ) : (
                      <tr>
                        <td colSpan={4}>No checkpoints captured yet.</td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>

              <h3>Transcript tail</h3>
              <div className="compact-list">
                {hostRunRecovery.transcript_tail.length ? (
                  hostRunRecovery.transcript_tail.slice(-6).reverse().map((entry: any) => (
                    <p key={`${entry.timestamp}-${entry.event_type}`}>
                      <strong>{entry.event_type}</strong> {entry.phase || "phase?"} / step {entry.step_index ?? "?"}
                      <span>{compact(entry.summary, 132)}</span>
                    </p>
                  ))
                ) : (
                  <Empty>No transcript tail yet.</Empty>
                )}
              </div>
            </>
          ) : (
            <Empty>{recoveryNotice}</Empty>
          )}
        </Panel>
  );
}
