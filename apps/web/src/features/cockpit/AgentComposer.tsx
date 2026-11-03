import Sender from "@ant-design/x/es/sender";
import { Button, Tooltip, Typography } from "antd";
import type { ReactNode } from "react";

import { Badge } from "../../components/ui";
import { cleanText } from "../../components/agent-conversation-utils";
import { phaseLabel as phaseDisplayLabel, targetTypeLabel } from "../../components/agent-conversation-labels";
import { compact } from "../../ui-format";
import { intakeNoteLabel } from "../../product/intake-note-messages";
import type { AgentRuntimeSession, OperatorIntakePlan } from "../../types";
import type { Localizer } from "./cockpitTypes";

function modeLabel(value: string | null | undefined, L: Localizer) {
  const normalized = value || "auto";
  const labels: Record<string, string> = {
    auto: "generated.auto.156a8d40",
    manual: "generated.manual.86f77b75",
    disabled: "generated.off.d1562175",
    enabled: "generated.on.c6399adc",
    recommend: "generated.recommend.9132ad1d",
    running: "generated.running",
    paused: "generated.paused.bf49675d",
    idle: "generated.idle",
    on: "generated.on.c6399adc",
    off: "generated.off.d1562175",
    builtin_direct_http: "generated.builtInWebFetch",
    direct_http: "generated.webFetch",
    direct_http_ready: "generated.webCitationsReady.af75fdf8",
    use_current_catalog: "generated.currentCatalog",
    auto_recommend: "generated.autoRecommend.870bb7a2",
    manual_select: "generated.manualSelect.e7c5489d",
    skip: "generated.skip.78e01956",
  };
  const label = labels[normalized];
  return label ? L(label) : cleanText(normalized);
}

/**
 * The entry the planner picked, in words.
 *
 * This line used to read "web_surface_assessment · url": the phase code and the target-type
 * token straight from the plan.  Both have names — the phase is the same one the pipeline strip
 * shows, and the target type is the one the scope form uses.
 */
function routeLabel(plan: OperatorIntakePlan | null, L: Localizer): string {
  if (!plan) return L("generated.routeAuto");
  const start = plan.start_phase || plan.intake_route?.recommended_start_phase || "";
  const targetType = plan.intake_route?.target_hints?.[0]?.target_type;
  const startLabel = start ? phaseDisplayLabel(start, L) : L("generated.routeAuto");
  const targetLabel = targetType ? targetTypeLabel(targetType, L) : "";
  return targetLabel ? `${startLabel} · ${targetLabel}` : startLabel;
}

/**
 * Why the plan picked its targets.
 *
 * Each target carries the reason the intake recognised it ("you gave this URL", "a port hint sat
 * next to the host").  The operator is the reader of that reason, so it is said in their
 * language; a reason no producer wrote is the model's own words and stands as it is.
 */
function intakeTargetNotes(plan: OperatorIntakePlan | null, L: Localizer): string {
  const notes = (plan?.targets || [])
    .map((target) => intakeNoteLabel(target.reason || "", L))
    .filter(Boolean);
  return [...new Set(notes)].slice(0, 3).join(" · ");
}

export function AgentComposer({
  L,
  promptValue,
  onPromptChange,
  onPlan,
  busy,
  agentRunning,
  waitingForUser,
  notice,
  modelLabel,
  accessLabel,
  plan,
  taskCreated,
  selectedRuntimeSession,
  onOpenWorkspace,
  onPause,
  onContinue,
  advancedSlot,
}: {
  L: Localizer;
  promptValue: string;
  onPromptChange: (value: string) => void;
  onPlan: () => void;
  busy: boolean;
  agentRunning: boolean;
  waitingForUser: boolean;
  notice: string;
  modelLabel: string;
  accessLabel: string;
  plan: OperatorIntakePlan | null;
  taskCreated: boolean;
  selectedRuntimeSession: AgentRuntimeSession | null;
  onOpenWorkspace: (workspace: string) => void;
  onPause: () => void;
  onContinue: (message?: string) => void;
  advancedSlot?: ReactNode;
}) {
  // `busy` also covers background refreshes and settings mutations.  It must
  // not turn the composer into a fake stop button while the Agent is idle;
  // only a live runtime session owns the send/stop state.
  const senderRunning = agentRunning;
  // Waiting for an operator is exactly when the composer must stay usable.
  // Gates still use their explicit approve/reject actions, while ordinary
  // clarification and recovery messages continue through this same surface.
  const senderDisabled = busy && !agentRunning;

  return (
    <div className="agent-composer-card">
      <Sender
        className="agent-sender"
        value={promptValue}
        loading={senderRunning}
        disabled={senderDisabled}
        onCancel={() => {
          if (agentRunning && selectedRuntimeSession) {
            onPause();
          }
        }}
        submitType="enter"
        autoSize={{ minRows: 2, maxRows: 8 }}
        onChange={(value) => onPromptChange(value)}
        onSubmit={() => {
          if ((!busy || agentRunning) && promptValue.trim()) {
            if (taskCreated && selectedRuntimeSession) {
              onContinue(promptValue.trim());
              onPromptChange("");
            } else {
              onPlan();
            }
          }
        }}
        placeholder={L(waitingForUser ? "cockpit.composer.waitingPlaceholder" : "cockpit.composer.placeholder")}
        footer={
          <div className="agent-composer-footer">
            <div className="agent-composer-hints">
              <Badge tone={taskCreated ? "ok" : plan ? "ready" : "neutral"}>
                {taskCreated ? L("generated.taskSession") : plan ? L("generated.planned.ce62d42c") : L("generated.draft")}
              </Badge>
              <Button className="composer-chip ant-composer-chip" type="text" onClick={() => onOpenWorkspace("settings")}>
                {L("generated.model")} · {compact(modelLabel, 28)}
              </Button>
              <Button className="composer-chip ant-composer-chip" type="text" onClick={() => onOpenWorkspace("settings")}>
                {L("generated.executionMode")} · {compact(accessLabel, 24)}
              </Button>
              <Button className="composer-chip ant-composer-chip" type="text" onClick={() => onOpenWorkspace("knowledge")}>
                Knowledge · {modeLabel(plan?.runtime_config?.knowledge_default, L)}
              </Button>
              <Button className="composer-chip ant-composer-chip" type="text" onClick={() => onOpenWorkspace("skills")}>
                Skills · {modeLabel(plan?.runtime_config?.skill_loading_default, L)}
              </Button>
              <Tooltip title={intakeTargetNotes(plan, L) || undefined}>
                <Button className="composer-chip ant-composer-chip" type="text" onClick={() => onOpenWorkspace("cockpit")}>
                  {L("generated.route")} · {routeLabel(plan, L)}
                </Button>
              </Tooltip>
              <span>{compact(cleanText(notice) || L("generated.planFirstThenConfirmTaskCreation"), 72)}</span>
              {agentRunning ? <Typography.Text type="secondary">{L("cockpit.composer.safePauseHint")}</Typography.Text> : null}
            </div>
          </div>
        }
      />
      {advancedSlot ? <div className="composer-settings compact">{advancedSlot}</div> : null}
    </div>
  );
}
