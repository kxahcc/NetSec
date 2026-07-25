import { Button, Space } from "antd";

import { Badge, Empty } from "./ui";
import { AdvancedSection } from "./product-workspace";
import { compact, runtimeTaskTone } from "../ui-format";
import type { EngagementAgentGraphRunHistoryRecord } from "../types";

type LFn = (zh: string, en: string) => string;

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

  return (
    <section className={`inspector-card graph-runtime-trace-card ${compactMode ? "compact" : ""}`}>
      <div className="inspector-head">
        <div>
          <p className="eyebrow">Graph Runtime</p>
          <h3>{L("Checkpoint、恢复与分叉", "Checkpoint, resume and fork")}</h3>
        </div>
        <Badge tone={latestRun ? runtimeTaskTone(latestRun.status) : "neutral"}>
          {latestRun ? statusLabel(latestRun.status, L) : L("未运行", "not run")}
        </Badge>
      </div>

      {!latestRun ? (
        <Empty>
          {L(
            "Agent Graph 运行后，这里会显示 thread、branch、checkpoint 和人工确认点。",
            "After an Agent Graph run, thread, branch, checkpoints and gates appear here.",
          )}
        </Empty>
      ) : (
        <>
          <div className="graph-runtime-main">
            <span>
              <strong>{compact(threadId, compactMode ? 18 : 28)}</strong>
              {L("线程", "thread")}
            </span>
            <span>
              <strong>{compact(branchId, compactMode ? 18 : 28)}</strong>
              {parentBranchId ? L(`分支 · 父 ${compact(parentBranchId, 16)}`, `branch · parent ${compact(parentBranchId, 16)}`) : L("分支", "branch")}
            </span>
            <span>
              <strong>{checkpointCount}</strong>
              Checkpoint
            </span>
          </div>

          <div className="summary-strip inspector-summary graph-runtime-strip">
            <span>{L("模式", "Mode")}: {compact(runtimeMode, 24)}</span>
            <span>{L("后端", "Backend")}: {latestRun.backend || "-"}</span>
            <span>{L("Checkpointer", "Checkpointer")}: {checkpointerActive ? compact(checkpointerType || "active", 24) : L("未启用", "inactive")}</span>
            {lastCheckpointId ? <span>{L("最新", "Latest")}: {compact(lastCheckpointId, 24)}</span> : null}
          </div>

          {lastCheckpointId || pendingInterruptIds.length ? (
            <Space className="button-row graph-runtime-actions" wrap>
              {lastCheckpointId ? (
                <Button size="small" onClick={() => copyCheckpoint(lastCheckpointId, onCopyCheckpoint)}>
                  {L("复制 checkpoint", "Copy checkpoint")}
                </Button>
              ) : null}
              {pendingInterruptIds.length && onOpenGates ? (
                <Button size="small" type="primary" onClick={onOpenGates}>
                  {L("处理确认项", "Review gates")}
                </Button>
              ) : null}
            </Space>
          ) : null}

          {resumeCheckpointId || forkCheckpointId ? (
            <div className="graph-runtime-resume">
              {resumeCheckpointId ? (
                <p>
                  <Badge tone="ready">{L("恢复", "resume")}</Badge>
                  <span>{compact(resumeCheckpointId, 42)}</span>
                </p>
              ) : null}
              {forkCheckpointId ? (
                <p>
                  <Badge tone="warn">{L("分叉", "fork")}</Badge>
                  <span>{compact(forkCheckpointId, 42)}</span>
                </p>
              ) : null}
            </div>
          ) : null}

          {pendingInterruptIds.length ? (
            <div className="graph-runtime-gates">
              <strong>{L("待确认 Gate", "Pending gates")}</strong>
              <div className="summary-strip inspector-summary">
                {pendingInterruptIds.slice(0, 4).map((interruptId) => (
                  <span key={interruptId}>{gateLabel(interruptId, L)}</span>
                ))}
              </div>
            </div>
          ) : null}

          {!compactMode && recentRuns.length > 1 ? (
            <AdvancedSection
              title={L("最近 Graph run", "Recent Graph runs")}
              meta={recentRuns.length}
              className="compact-advanced"
              bodyClassName="graph-runtime-run-list"
            >
              {recentRuns.slice(0, 5).map((run) => (
                <p key={run.run_id}>
                  <strong>{compact(run.run_id, 24)}</strong>
                  <span>
                    {statusLabel(run.status, L)} · {compact(run.current_node || "-", 28)} · {run.checkpoint_count} cp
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
  const labels: Record<string, [string, string]> = {
    completed: ["已完成", "completed"],
    interrupted: ["等待确认", "interrupted"],
    blocked: ["已阻塞", "blocked"],
    failed: ["失败", "failed"],
  };
  const label = labels[String(value || "").toLowerCase()];
  return label ? L(label[0], label[1]) : compact(value || "-", 24);
}

function gateLabel(value: string, L: LFn): string {
  const labels: Record<string, [string, string]> = {
    confirm_scope: ["确认 Scope", "Confirm scope"],
    approve_assets: ["批准资产", "Approve assets"],
    select_stage2_targets: ["选择深测目标", "Select Stage 2 targets"],
    approve_high_risk_host_action: ["高风险动作", "High-risk action"],
    publish_skill: ["发布 Skill", "Publish Skill"],
  };
  const label = labels[value];
  return label ? L(label[0], label[1]) : compact(value.replace(/_/g, " "), 42);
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
