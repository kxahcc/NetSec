import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { CloseCircleOutlined, EyeOutlined, FileTextOutlined, ReloadOutlined, SettingOutlined } from "@ant-design/icons";
import { Button, Input, Select, Space, Tooltip } from "antd";
import type { Dispatch, SetStateAction } from "react";

import { Badge, Empty, Panel } from "./ui";
import { AdvancedSection } from "./product-workspace";
import { useI18n } from "../i18n";
import { compact, runtimeTaskTone } from "../ui-format";
import { formatTimestamp } from "../product/time-format";
import { toolLabel } from "./agent-conversation-labels";
import {
  budgetStatusLabel,
  checkpointDisplayLabel,
  controlActionLabel,
  hostPhaseLabel,
  hostLatestProgressLabel,
  hostStepLabel,
  routeSourceLabel,
} from "./host-run-readings";
import { eventTypeLabel } from "./agent-conversation-labels";
import { controlReasonLabel, runSummaryLabel } from "../product/run-vocabulary";
import type { HostRunRecord, HostRunRecoveryResponse } from "../types";
import type { RunAction } from "../app/useRunAction";

/**
 * What this panel needs to answer "can this run be resumed, and from where".
 *
 * It reads the run's recovery state, its checkpoints and the resume action -- the same
 * readings the pre-rework panel showed.  It deliberately does not show the stage-progress
 * projection: the run's obligations are the story now, and this panel's subject is
 * recovery.
 */
export interface HostRunRecoveryPanelProps {
  hostRunRecovery: HostRunRecoveryResponse | null;
  hostRunTargetLabel: (run: HostRunRecord) => string;
  tokenText: (value: unknown) => string;
  llmBudgetTone: (status: string) => string;
  llmRouteLabel: (route: Record<string, unknown>) => string;
  latestRecapHeadline: (recovery: HostRunRecoveryResponse | null) => string;
  memoryNames: (rows?: Array<Record<string, unknown>>) => string;
  recoveryCheckpointInput: string;
  setRecoveryCheckpointInput: Dispatch<SetStateAction<string>>;
  prepareResumeHostRun: (runId?: string, checkpointId?: string) => Promise<unknown>;
  syncHostRunEvidence: (runId?: string) => Promise<unknown>;
  selectedHostRun: HostRunRecord | null;
  selectedHostRunId: string;
  cancelHostRun: (runId: string, terminateProcess?: boolean) => Promise<void>;
  TERMINAL_HOST_RUN_STATUSES: ReadonlySet<string>;
  recoveryNotice: string;
  runAction: RunAction;
}

const INTERNAL_ID_PATTERN = /(host_asset_url_[0-9a-z_]+|handoff_[0-9a-f]{8,}|agent_action_[0-9a-z]+|reportdoc_[0-9a-z]+|graph-run-[0-9a-f]+)/i;

/**
 * Control reasons are authored by the runtime scheduler and can embed the internal Host
 * run namespace ("initialize the Host Mission graph for host_asset_url_..._handoff_...").
 *
 * The identifier is replaced *in place*: the sentence still says what the run is doing,
 * the reader never sees the namespace, and the raw text stays in the tooltip.  It used to
 * be replaced wholesale by a sentence explaining that the tooltip existed -- the reader
 * was told about the interface instead of about the run.
 */
function controlReasonText(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const raw = String(value || "").trim();
  if (!raw) return "";
  const phrased = controlReasonLabel(L, raw);
  if (phrased) return phrased;
  const masked = raw.replace(new RegExp(INTERNAL_ID_PATTERN.source, "gi"), L("host.recovery.controlReasonRef"));
  return compact(masked, 80);
}

function runtimeModelLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "native").trim().toLowerCase();
  const key = `host.toolRuntime.model.${normalized}`;
  const label = L(key);
  return label && label !== key ? label : normalized.replace(/[_-]+/g, " ");
}

/**
 * What one transcript entry adds beyond its own name.
 *
 * The runtime records free text in `summary`, and the platform used to fall back to the
 * *event type* when a payload carried none -- so the panel printed the protocol name
 * ("agent_runtime.task_execution_envelope_loaded") under a heading that already said the
 * same thing in words.  A body identical to the event type carries nothing the heading does
 * not, so it is dropped rather than shown.
 */
function transcriptBody(
  entry: { event_type?: string; summary?: unknown },
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  const summary = String(entry.summary || "").trim();
  if (!summary || summary === String(entry.event_type || "").trim()) return "";
  return compact(runSummaryLabel(L, summary) || summary, 132);
}

/**
 * The phase and step a transcript entry happened at.
 *
 * Both halves are optional: an entry recorded outside a graph node has no phase, and a
 * phase with no step is still worth one word.  The panel used to print the phase's empty
 * placeholder anyway ("已装载执行上下文 - · 步骤 10"), which reads as a dash where a fact
 * should be.
 */
function transcriptPlacement(
  entry: { phase?: string | null },
  stepIndex: number | null,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  const phase = String(entry.phase || "").trim();
  const stepText = stepIndex === null ? "" : `${L("generated.step")} ${stepIndex}`;
  return [phase ? hostPhaseLabel(phase, L) : "", stepText].filter(Boolean).join(" · ");
}

/**
 * Which step a transcript entry happened in.
 *
 * Measured on a real run: the recovery payload stamps `step_index` on checkpoint summaries
 * but leaves it null on all twelve transcript entries, so the panel printed "step not
 * recorded" beside events that plainly belong to a known step.  The checkpoints carry both
 * a step and a time, so the entry's own timestamp places it on that timeline -- the number
 * comes from the payload, it is not invented.
 */
function stepAtEntry(
  entry: { step_index?: number | null; timestamp?: string },
  checkpoints: Array<{ step_index?: number; created_at?: string }>,
): number | null {
  if (typeof entry.step_index === "number") return entry.step_index;
  const at = Date.parse(String(entry.timestamp || ""));
  if (Number.isNaN(at)) return null;
  let step: number | null = null;
  let latest = Number.NEGATIVE_INFINITY;
  for (const checkpoint of checkpoints || []) {
    const when = Date.parse(String(checkpoint.created_at || ""));
    if (Number.isNaN(when) || when > at) continue;
    if (when >= latest) {
      latest = when;
      if (typeof checkpoint.step_index === "number") step = checkpoint.step_index;
    }
  }
  return step;
}

export function HostRunRecoveryPanel(props: HostRunRecoveryPanelProps) {
  const { locale, L } = useI18n();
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
              <small>{L("generated.checkpointAndFork")}</small>
              <strong>{L("generated.runRecoveryAndAdvancedDetails")}</strong>
            </span>
          }
          meta={
            <Badge tone={hostRunRecovery?.session_index?.resume_ready ? "ok" : "neutral"}>
              {hostRunRecovery?.session_index?.resume_ready ? L("generated.resumeReady.0083b596") : L("generated.openWhenNeeded")}
            </Badge>
          }
          className="panel span-12 host-recovery-section"
        >
          {hostRunRecovery ? (
            <>
              <p className="muted">{L("host.recovery.whenToUse")}</p>
              <div className="summary-strip">
                <span>{hostPhaseLabel(hostRunRecovery.session_index.latest_phase || hostRunRecovery.flow.latest_phase || "idle", L)}</span>
                <span>
                  {hostLatestProgressLabel(
                    hostRunRecovery.session_index.latest_step_index || hostRunRecovery.flow.latest_step_index,
                    hostRunRecovery.session_index.latest_phase || hostRunRecovery.flow.latest_phase,
                    L,
                  )}
                </span>
                <span>
                  {hostRunRecovery.session_index.checkpoint_count || hostRunRecovery.flow.checkpoint_count || 0}{" "}
                  {L("generated.checkpoint.9528cb7f")}
                </span>
                <span>{hostRunRecovery.flow.resume_count || 0} {L("generated.resumeS")}</span>
                <span>{hostRunRecovery.session_index.resume_ready ? L("generated.resumeReady") : L("generated.notReady.d7b5cfe8")}</span>
                <span>
                  {hostRunRecovery.session_index.source_run_id ? (
                    <Tooltip title={hostRunRecovery.session_index.source_run_id}>
                      {L("generated.sourceRun")}: {compact(hostRunRecovery.session_index.source_run_id, 18)}
                    </Tooltip>
                  ) : L("generated.noFork")}
                </span>
              </div>
              <div className="callout">
                <p>
                  <strong>{L("generated.currentHostRun")}</strong> · {hostRunTargetLabel(hostRunRecovery.host_run)}
                </p>
                <p>
                  {L("generated.model")} {hostRunRecovery.session_index.llm_provider || "-"} / {hostRunRecovery.session_index.llm_model || "-"} ·{" "}
                  {controlActionLabel(hostRunRecovery.session_index.last_control_action, L)}{" "}
                  {hostRunRecovery.session_index.last_control_reason ? (
                    <Tooltip title={hostRunRecovery.session_index.last_control_reason}>
                      <span className="muted">{controlReasonText(hostRunRecovery.session_index.last_control_reason, L)}</span>
                    </Tooltip>
                  ) : null}
                </p>
                <p>
                  {L("generated.llmUsage")} {tokenText(hostRunRecovery.llm_usage?.totals?.total_tokens)} tokens ·{" "}
                  <Badge tone={llmBudgetTone(String(hostRunRecovery.llm_usage?.budget?.status || ""))}>
                    {budgetStatusLabel(String(hostRunRecovery.llm_usage?.budget?.status || "untracked"), L)}
                  </Badge>{" "}
                  {L("generated.remaining")} {tokenText(hostRunRecovery.llm_usage?.budget?.remaining_tokens)} / {L("generated.limit")}{" "}
                  {tokenText(hostRunRecovery.llm_usage?.budget?.limit_tokens)}
                </p>
                <p>
                  {L("generated.modelRoute")}{" "}
                  {hostRunRecovery.llm_usage?.last_route && llmRouteLabel(hostRunRecovery.llm_usage.last_route) !== "-"
                    ? llmRouteLabel(hostRunRecovery.llm_usage.last_route)
                    : L("generated.notConfigured")}
                  {hostRunRecovery.llm_usage?.last_route?.fallback_used ? ` · ${L("generated.fallbackUsed")}` : ""}
                  {hostRunRecovery.llm_usage?.last_route?.failure_count
                    ? ` · ${hostRunRecovery.llm_usage.last_route.failure_count} ${L("generated.failedRouteS")}`
                    : ""}
                </p>
                <p>
                  <strong>{L("generated.hostToolRuntime")}</strong>{" "}
                  {hostRunRecovery.tool_runtime_manifest?.available ? (
                    <>
                      {L("generated.runtimeMode")}:{" "}
                      {runtimeModelLabel(hostRunRecovery.tool_runtime_manifest.runtime_model, L)}
                      {/* The count is what the run's tool loop called, not the size of the
                          catalog it was handed.  The old label said "available built-in
                          tools", which the number never was; a "missing tools" figure sat
                          beside it and was always zero, which is not a reading. */}
                      {" · "}
                      {L("host.toolRuntime.calledTools")}{" "}
                      {hostRunRecovery.tool_runtime_manifest.registered_native_tool_count}
                      {" · "}{L("generated.externalToolConnections")}{" "}
                      {hostRunRecovery.tool_runtime_manifest.external_mcp_tool_count}
                    </>
                  ) : (
                    L("generated.toolManifestPending")
                  )}
                </p>
                {hostRunRecovery.tool_runtime_manifest?.top_native_tools?.length ? (
                  <p>
                    {/* These are the tools the run called, in the order the ledger first saw
                        them -- the same set the count above names.  The label used to say
                        "available tools", which reads as the catalog the run was handed. */}
                    {L("host.toolRuntime.calledToolsList")}{" "}
                    {hostRunRecovery.tool_runtime_manifest.top_native_tools.slice(0, 5).map((tool: any) => (
                      <Tooltip title={tool} key={tool}>
                        <span className="badge">{toolLabel(String(tool), L)}</span>
                      </Tooltip>
                    ))}
                  </p>
                ) : null}
                {hostRunRecovery.tool_runtime_manifest?.warnings?.length ? (
                  <p className="muted">
                    {L("generated.toolWarnings")}{hostRunRecovery.tool_runtime_manifest.warnings.slice(0, 2).join(" / ")}
                  </p>
                ) : null}
                <p>
                  {L("generated.snapshot.3fc4ad97")} {hostRunRecovery.snapshot_check?.ok ? L("generated.ok") : L("generated.pending.8ba67f3e")}
                  {hostRunRecovery.snapshot_check?.reason ? ` · ${hostRunRecovery.snapshot_check.reason}` : ""}
                  {hostRunRecovery.latest_recap ? ` · ${L("generated.recap")} ${compact(latestRecapHeadline(hostRunRecovery), 48) || L("generated.available")}` : ""}
                </p>
                <p>
                  {L("generated.skillSummary", {
                    value1: hostRunRecovery.session_index.recommended_skills.length,
                    value2: hostRunRecovery.session_index.loaded_skills.length,
                  })}
                  {hostRunRecovery.session_index.loaded_skills.length
                    ? ` · ${memoryNames(hostRunRecovery.session_index.loaded_skills.slice(0, 2))}`
                    : ""}
                </p>
                <p>
                  {L("generated.knowledgeSummary", {
                    value1: hostRunRecovery.session_index.recommended_knowledge.length,
                    value2: hostRunRecovery.session_index.loaded_knowledge.length,
                  })}
                  {hostRunRecovery.session_index.loaded_knowledge.length
                    ? ` · ${memoryNames(hostRunRecovery.session_index.loaded_knowledge.slice(0, 2))}`
                    : ""}
                </p>
                <Space className="host-recovery-actions" wrap>
                  <label className="host-recovery-checkpoint-field">
                    <span>{L("host.recovery.checkpointInputLabel")}</span>
                    {hostRunRecovery.checkpoint_summaries.length ? (
                      // The list is the run's own checkpoints, so the reader picks one
                      // instead of typing an id they would have to find elsewhere.  An
                      // empty run says so rather than offering a dead text box.
                      <Select
                        value={recoveryCheckpointInput || undefined}
                        onChange={setRecoveryCheckpointInput}
                        placeholder={L("host.recovery.checkpointPick")}
                        aria-label={L("runtime.graph.checkpointShort")}
                        showSearch
                        optionFilterProp="label"
                        options={hostRunRecovery.checkpoint_summaries.map((checkpoint) => ({
                          value: checkpoint.checkpoint_id,
                          label: `${compact(checkpoint.checkpoint_id, 20)} · ${hostStepLabel(
                            checkpoint.step_index,
                            checkpoint.phase,
                            L,
                          )}${checkpoint.is_latest ? ` · ${L("generated.latest")}` : ""}`,
                        }))}
                      />
                    ) : (
                      <span className="muted">{L("host.recovery.noCheckpoints")}</span>
                    )}
                  </label>
                  <Button type="primary" onClick={() => runAction(prepareResumeHostRun, L("generated.resumeMissionFailed"))}>
                    {L("generated.resumeFromCheckpoint")}
                  </Button>
                  <Button
                    onClick={() => runAction(syncHostRunEvidence, L("generated.syncHostEvidenceFailed"))}
                    disabled={!selectedHostRun?.log_artifact_uri}
                  >
                    {L("generated.syncEvidence")}
                  </Button>
                  <Button
                    danger
                    onClick={() =>
                      selectedHostRunId && runAction(() => cancelHostRun(selectedHostRunId), L("generated.cancelHostRunFailed"))
                    }
                    disabled={!selectedHostRun || TERMINAL_HOST_RUN_STATUSES.has(selectedHostRun.status)}
                  >
                    {L("generated.cancelRun")}
                  </Button>
                </Space>
                <p className="muted">{L("generated.useLatestToResumeFromTheMostRecentCheckpointOrPickOne")}</p>
              </div>

              <h3>{L("generated.llmBudgetAndRoutes")}</h3>
              <div className="compact-list">
                {hostRunRecovery.llm_usage?.routes?.length ? (
                  hostRunRecovery.llm_usage.routes.slice(-3).reverse().map((route: any, index: number) => (
                    <p key={`${String(route.timestamp || index)}-${String(route.label || "route")}`}>
                      <strong>{llmRouteLabel(route)}</strong>
                      <span>
                        {routeSourceLabel(String(route.source || "runtime"), L)} ·{" "}
                        {hostStepLabel(route.step_index, route.phase || route.node_id, L)} ·{" "}
                        {route.fallback_used ? L("generated.fallback") : L("generated.primary")}
                      </span>
                    </p>
                  ))
                ) : (
                  <Empty>{L("generated.noLlmRouteTelemetryYet")}</Empty>
                )}
                {hostRunRecovery.llm_usage?.budget_events?.length ? (
                  <p className="muted">
                    {L("generated.latestBudgetEvent")}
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

              <h3>{L("generated.checkpointTrail")}</h3>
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
                    {hostRunRecovery.checkpoint_summaries.length ? (
                      hostRunRecovery.checkpoint_summaries.slice(-6).map((checkpoint: any, index: number) => (
                        <tr key={checkpoint.checkpoint_id} className={checkpoint.is_latest ? "row-selected" : ""}>
                          <td>
                            <Tooltip title={checkpoint.checkpoint_id}>
                              <strong>{checkpointDisplayLabel(index + 1, L)}</strong>
                            </Tooltip>
                            {checkpoint.is_latest ? (
                              <>
                                {" "}
                                <Badge tone="ready">{L("generated.latest.73438282")}</Badge>
                              </>
                            ) : null}
                            <div>
                              <Button size="small" onClick={() => setRecoveryCheckpointInput(checkpoint.checkpoint_id)}>
                                {L("generated.use")}
                              </Button>
                            </div>
                          </td>
                          <td>
                            {transcriptPlacement(checkpoint, checkpoint.step_index ?? null, L)}
                            <div className="muted">{eventTypeLabel(checkpoint.event || "checkpoint", L)}</div>
                          </td>
                          <td>{checkpoint.pending_actions.map((action: string) => controlActionLabel(action, L)).join(", ") || "-"}</td>
                          {/* Raw ISO truncated to 18 characters read "2026-09-17T04:3…" in a
                              Chinese panel; the console has one timestamp format now. */}
                          <td>{formatTimestamp(checkpoint.created_at)}</td>
                        </tr>
                      ))
                    ) : (
                      <tr>
                        <td colSpan={4}>{L("generated.noCheckpointsCapturedYet")}</td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>

              <h3>{L("generated.transcriptTail")}</h3>
              <div className="compact-list">
                {hostRunRecovery.transcript_tail.length ? (
                    hostRunRecovery.transcript_tail.slice(-6).reverse().map((entry: any) => (
                      <p key={`${entry.timestamp}-${entry.event_type}`}>
                        <strong>{eventTypeLabel(entry.event_type, L)}</strong>{" "}
                        {transcriptPlacement(
                          entry,
                          stepAtEntry(entry, hostRunRecovery.checkpoint_summaries),
                          L,
                        )}
                        {transcriptBody(entry, L) ? <span>{transcriptBody(entry, L)}</span> : null}
                    </p>
                  ))
                ) : (
                  <Empty>{L("generated.noTranscriptTailYet")}</Empty>
                )}
              </div>
            </>
          ) : (
            <Empty>{recoveryNotice}</Empty>
          )}
        </AdvancedSection>
  );
}
