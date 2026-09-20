import { Button, Select, Space } from "antd";
import { useEffect, useState } from "react";

import { Badge, Empty } from "./ui";
import { AdvancedSection } from "./product-workspace";
import { compact, runtimeTaskTone } from "../ui-format";
import type { EngagementAgentGraphRunHistoryRecord } from "../types";

type LFn = (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;

export function GraphRuntimeTraceCard({
  L,
  latestRun,
  runs,
  compactMode = false,
  onOpenGates,
  onCopyCheckpoint,
}: {
  L: LFn;
  latestRun?: EngagementAgentGraphRunHistoryRecord | null;
  runs?: EngagementAgentGraphRunHistoryRecord[];
  compactMode?: boolean;
  onOpenGates?: () => void;
  onCopyCheckpoint?: (checkpointId: string) => void;
}) {
  const trace = runtimeTrace(latestRun);
  const recentRuns = runs || [];
  const checkpointIds = stringList(trace.checkpoint_ids).length
    ? stringList(trace.checkpoint_ids)
    : latestRun?.checkpoint_ids || [];
  const pendingInterruptIds = stringList(trace.pending_interrupt_ids).length
    ? stringList(trace.pending_interrupt_ids)
    : latestRun?.pending_interrupt_ids || [];
  const checkpointCount = numberValue(trace.checkpoint_count, latestRun?.checkpoint_count || checkpointIds.length);
  const threadId = stringValue(trace.effective_thread_id) || latestRun?.final_state?.graph_thread_id || "-";
  const branchId = stringValue(trace.effective_branch_id) || latestRun?.final_state?.branch_id || "-";
  const parentBranchId = stringValue(trace.parent_branch_id) || latestRun?.final_state?.parent_branch_id || "";
  const lastCheckpointId = stringValue(trace.last_checkpoint_id) || checkpointIds.at(-1) || "";
  const resumeCheckpointId = stringValue(trace.requested_resume_from_checkpoint_id);
  const forkCheckpointId = stringValue(trace.requested_fork_from_checkpoint_id);
  const checkpointerActive = booleanValue(trace.checkpointer_active);
  const checkpointerType = stringValue(trace.checkpointer_type);
  const runtimeMode = latestRun?.graph_runtime_mode || stringValue(trace.mode) || "-";

  /**
   * Which checkpoint the reader is looking at.
   *
   * The card named only the run's latest checkpoint, so "查看 LangGraph 检查点" led to a single
   * id and no way to see the others (the operator's words: "说是加载检查点，但也没可选的
   * 检查点").  The run record carries the ids it wrote; they are listed here and the one the
   * reader picks is the one 复制检查点 hands over.  Resuming or forking from it still happens
   * in the recovery panel (分支/检查点), which owns those controls.
   */
  const [selectedCheckpointId, setSelectedCheckpointId] = useState("");
  useEffect(() => {
    const fallback = lastCheckpointId || checkpointIds.at(-1) || "";
    setSelectedCheckpointId((current) =>
      current && checkpointIds.includes(current) ? current : fallback,
    );
    // `checkpointIds` is a fresh array on every render; the join is what actually changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [checkpointIds.join("|"), lastCheckpointId]);
  const selectedCheckpoint = selectedCheckpointId || lastCheckpointId;

  return (
    <section className={`inspector-card graph-runtime-trace-card ${compactMode ? "compact" : ""}`}>
      <div className="inspector-head">
        <div>
          <p className="eyebrow">{L("generated.graphRuntimeTrace")}</p>
          <h3>{L("generated.checkpointResumeAndFork")}</h3>
        </div>
        <Badge tone={latestRun ? runtimeTaskTone(latestRun.status) : "neutral"}>
          {latestRun ? statusLabel(latestRun.status, L) : L("generated.notRun")}
        </Badge>
      </div>

      {!latestRun ? (
        <Empty>
          {L("generated.afterAnAgentGraphRunThreadBranchCheckpointsAndGatesAppearHere")}
        </Empty>
      ) : (
        <>
          <div className="graph-runtime-main">
            <span>
              <strong>{compact(threadId, compactMode ? 18 : 28)}</strong>
              {L("generated.thread")}
            </span>
            <span>
              <strong>{compact(branchId, compactMode ? 18 : 28)}</strong>
              {parentBranchId ? L("generated.branchParent", { value1: compact(parentBranchId, 16) }) : L("generated.branch")}
            </span>
            <span>
              <strong>{checkpointCount}</strong>
              {L("runtime.graph.checkpointShort")}
            </span>
          </div>

          <div className="summary-strip inspector-summary graph-runtime-strip">
            <span>{L("generated.mode")}: {compact(runtimeMode, 24)}</span>
            <span>{L("generated.backend")}: {latestRun.backend || "-"}</span>
            <span>{L("generated.checkpointer")}: {checkpointerActive ? compact(checkpointerType || "active", 24) : L("generated.inactive")}</span>
            {checkpointIds.length > 1 && !compactMode ? (
              <span className="graph-runtime-checkpoint-picker">
                {/* The select *is* the checkpoint field; repeating its name beside it read
                    "检查点 检查点 8 · 最新 · …". */}
                <Select
                  size="small"
                  value={selectedCheckpointId || undefined}
                  onChange={(value) => setSelectedCheckpointId(String(value))}
                  popupMatchSelectWidth={false}
                  options={checkpointIds.map((checkpointId, index) => ({
                    value: checkpointId,
                    label: `${L("generated.checkpointNumber", { value1: index + 1 })}${
                      index === checkpointIds.length - 1 ? ` · ${L("generated.latest")}` : ""
                    } · ${compact(checkpointId, 12)}`,
                  }))}
                />
              </span>
            ) : lastCheckpointId ? (
              <span>{L("generated.latest")}: {compact(lastCheckpointId, 24)}</span>
            ) : null}
          </div>

          {selectedCheckpoint || pendingInterruptIds.length ? (
            <Space className="button-row graph-runtime-actions" wrap>
              {selectedCheckpoint ? (
                <Button size="small" onClick={() => copyCheckpoint(selectedCheckpoint, onCopyCheckpoint)}>
                  {L("generated.copyCheckpoint")}
                </Button>
              ) : null}
              {pendingInterruptIds.length && onOpenGates ? (
                <Button size="small" type="primary" onClick={onOpenGates}>
                  {L("generated.reviewGates")}
                </Button>
              ) : null}
            </Space>
          ) : null}

          {resumeCheckpointId || forkCheckpointId ? (
            <div className="graph-runtime-resume">
              {resumeCheckpointId ? (
                <p>
                  <Badge tone="ready">{L("generated.resume")}</Badge>
                  <span>{compact(resumeCheckpointId, 42)}</span>
                </p>
              ) : null}
              {forkCheckpointId ? (
                <p>
                  <Badge tone="warn">{L("generated.fork")}</Badge>
                  <span>{compact(forkCheckpointId, 42)}</span>
                </p>
              ) : null}
            </div>
          ) : null}

          {pendingInterruptIds.length ? (
            <div className="graph-runtime-gates">
              <strong>{L("generated.pendingGates")}</strong>
              <div className="summary-strip inspector-summary">
                {pendingInterruptIds.slice(0, 4).map((interruptId) => (
                  <span key={interruptId}>{gateLabel(interruptId, L)}</span>
                ))}
              </div>
            </div>
          ) : null}

          {!compactMode && recentRuns.length > 1 ? (
            <AdvancedSection
              title={L("generated.recentGraphRuns")}
              meta={recentRuns.length}
              className="compact-advanced"
              bodyClassName="graph-runtime-run-list"
            >
              {recentRuns.slice(0, 5).map((run) => (
                <p key={run.run_id}>
                  <strong>{compact(run.run_id, 24)}</strong>
                  <span>
                    {statusLabel(run.status, L)} · {graphNodeLabel(run.current_node, L)} · {run.checkpoint_count}{" "}
                    {L("runtime.graph.checkpointShort")}
                  </span>
                </p>
              ))}
            </AdvancedSection>
          ) : null}
        </>
      )}
    </section>
  );
}

function runtimeTrace(run?: EngagementAgentGraphRunHistoryRecord | null): Record<string, unknown> {
  return run?.graph_runtime_trace && typeof run.graph_runtime_trace === "object" ? run.graph_runtime_trace : {};
}

function stringValue(value: unknown): string {
  return typeof value === "string" ? value.trim() : "";
}

function numberValue(value: unknown, fallback = 0): number {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim()) {
    const parsed = Number.parseInt(value, 10);
    return Number.isFinite(parsed) ? parsed : fallback;
  }
  return fallback;
}

function booleanValue(value: unknown): boolean {
  if (typeof value === "boolean") return value;
  if (typeof value === "string") return ["true", "1", "yes", "active"].includes(value.trim().toLowerCase());
  return false;
}

function stringList(value: unknown): string[] {
  return Array.isArray(value) ? value.map((item) => String(item).trim()).filter(Boolean) : [];
}

function statusLabel(value: string, L: LFn): string {
  const labels: Record<string, string> = {
    completed: "generated.completed.2bd9e31b",
    interrupted: "generated.interrupted",
    blocked: "generated.blocked.5cc2193c",
    failed: "generated.failed.a15f8ba3",
  };
  const label = labels[String(value || "").toLowerCase()];
  return label ? L(label) : compact(value || "-", 24);
}

/**
 * Graph run history carries the raw LangGraph node name (`report_recovery`).
 * Known nodes get a readable, localized label; unknown ones fall back to a
 * humanized token so the diagnostics view never shows a bare identifier.
 */
function graphNodeLabel(value: string | null | undefined, L: LFn): string {
  const raw = String(value || "").trim();
  if (!raw) return "-";
  const label = L(`runtime.graph.node.${raw.toLowerCase()}`);
  if (label && label !== `runtime.graph.node.${raw.toLowerCase()}`) return label;
  return raw.replace(/[_-]+/g, " ");
}

function gateLabel(value: string, L: LFn): string {
  const labels: Record<string, string> = {
    confirm_scope: "generated.confirmScope.6abfdf99",
    approve_assets: "generated.approveAssets",
    select_stage2_targets: "generated.selectStage2Targets",
    approve_high_risk_host_action: "generated.highRiskAction",
    publish_skill: "generated.publishSkill",
  };
  const label = labels[value];
  return label ? L(label) : compact(value.replace(/_/g, " "), 42);
}

function copyCheckpoint(checkpointId: string, onCopyCheckpoint?: (checkpointId: string) => void) {
  if (onCopyCheckpoint) {
    onCopyCheckpoint(checkpointId);
    return;
  }
  if (typeof navigator !== "undefined" && navigator.clipboard) {
    void navigator.clipboard.writeText(checkpointId);
  }
}
