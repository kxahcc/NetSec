import { Sender } from "@ant-design/x";
import { Button } from "antd";
import type { ReactNode } from "react";

import { Badge } from "../../components/ui";
import { cleanText } from "../../components/agent-conversation-utils";
import { compact } from "../../ui-format";
import type { AgentRuntimeSession, OperatorIntakePlan } from "../../types";
import type { Localizer } from "./cockpitTypes";

function modeLabel(value: string | null | undefined, L: Localizer) {
  const normalized = value || "auto";
  const labels: Record<string, [string, string]> = {
    auto: ["自动", "Auto"],
    manual: ["手动", "Manual"],
    disabled: ["关闭", "Off"],
    enabled: ["开启", "On"],
    recommend: ["推荐", "Recommend"],
    running: ["运行中", "Running"],
    paused: ["已暂停", "Paused"],
    idle: ["空闲", "Idle"],
    on: ["开启", "On"],
    off: ["关闭", "Off"],
    builtin_direct_http: ["内置网页获取", "Built-in web fetch"],
    direct_http: ["网页获取", "Web fetch"],
    direct_http_ready: ["联网引用可用", "Web citations ready"],
    use_current_catalog: ["当前知识库", "Current catalog"],
    auto_recommend: ["自动推荐", "Auto recommend"],
    manual_select: ["手动选择", "Manual select"],
    skip: ["跳过", "Skip"],
  };
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : cleanText(normalized);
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
  const senderDisabled = (busy && !agentRunning) || waitingForUser;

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
          if (!busy && promptValue.trim()) {
            if (taskCreated && selectedRuntimeSession) {
              onContinue(promptValue.trim());
              onPromptChange("");
            } else {
              onPlan();
            }
          }
        }}
        placeholder={L(
          waitingForUser
            ? "请先在右侧处理当前人工确认，再继续和 Agent 对话。"
            : "描述域名、URL、CIDR、IP、端口或你的测试目标，Agent 会识别起点并生成可审核方案。",
          waitingForUser
            ? "Resolve the current Human Gate on the right before continuing the Agent conversation."
            : "Describe a domain, URL, CIDR, IP, port or test goal. The Agent will infer the start point and produce a reviewable plan.",
        )}
        footer={
          <div className="agent-composer-footer">
            <div className="agent-composer-hints">
              <Badge tone={taskCreated ? "ok" : plan ? "ready" : "neutral"}>
                {taskCreated ? L("任务会话", "task session") : plan ? L("已规划", "planned") : L("待规划", "draft")}
              </Badge>
              <Button className="composer-chip ant-composer-chip" type="text" onClick={() => onOpenWorkspace("settings")}>
                {L("模型", "Model")} · {compact(modelLabel, 28)}
              </Button>
              <Button className="composer-chip ant-composer-chip" type="text" onClick={() => onOpenWorkspace("settings")}>
                {L("执行模式", "Execution mode")} · {compact(accessLabel, 24)}
              </Button>
              <Button className="composer-chip ant-composer-chip" type="text" onClick={() => onOpenWorkspace("knowledge")}>
                Knowledge · {modeLabel(plan?.runtime_config?.knowledge_default, L)}
              </Button>
              <Button className="composer-chip ant-composer-chip" type="text" onClick={() => onOpenWorkspace("skills")}>
                Skills · {modeLabel(plan?.runtime_config?.skill_loading_default, L)}
              </Button>
              <span>{compact(cleanText(notice) || L("先规划，再确认创建任务。", "Plan first, then confirm task creation."), 72)}</span>
            </div>
          </div>
        }
      />
      {advancedSlot ? <div className="composer-settings compact">{advancedSlot}</div> : null}
    </div>
  );
}
