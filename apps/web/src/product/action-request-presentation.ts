import type { ActionRequest } from "../types";

export type ProductLocalizer = (zh: string, en: string) => string;

export type ActionRequestPresentation = {
  title: string;
  description: string;
  gateLabel: string;
  riskLabel: string;
  approveLabel: string;
  rejectLabel: string;
  cancelLabel: string;
};

type GateCopy = {
  title: [string, string];
  description: [string, string];
  gateLabel: [string, string];
  approveLabel?: [string, string];
};

const GATE_COPY: Record<string, GateCopy> = {
  scope_confirmation: {
    title: ["确认授权范围", "Confirm authorized scope"],
    description: ["请确认任务目标和允许范围。Agent 后续操作只会在本次授权边界内推进。", "Confirm the targets and allowed scope. The Agent will remain within this authorized boundary."],
    gateLabel: ["Scope 确认", "Scope confirmation"],
  },
  asset_approval: {
    title: ["审核发现的资产", "Review discovered assets"],
    description: ["请确认选中的候选资产属于授权范围；批准后 Agent 将继续 Web/API 攻击面探测。", "Confirm that the selected candidates are authorized; the Agent will then continue Web/API surface discovery."],
    gateLabel: ["资产审核", "Asset approval"],
    approveLabel: ["批准选中资产", "Approve selected assets"],
  },
  target_selection: {
    title: ["选择 Host 深测目标", "Select Host pentest targets"],
    description: ["请确认要进入第二阶段的目标。每个目标都会创建独立的 Host 任务和会话。", "Confirm the Stage 2 targets. Each target will receive an isolated Host mission and conversation."],
    gateLabel: ["目标选择", "Target selection"],
    approveLabel: ["创建 Host 深测任务", "Create Host missions"],
  },
  host_runtime_start: {
    title: ["启动 Host Agent", "Start Host Agent"],
    description: ["目标、模型、Skills、Knowledge 和工具环境已准备好。确认后开始该目标的 Host proof-loop。", "Target, model, Skills, Knowledge and tools are ready. Continue to start the Host proof-loop."],
    gateLabel: ["Host 启动确认", "Host start review"],
    approveLabel: ["启动 Host Agent", "Start Host Agent"],
  },
  high_risk_action: {
    title: ["审核高风险操作", "Review high-risk action"],
    description: ["Agent 已给出目标、理由和预期证据。请在执行前确认本次高风险操作。", "The Agent supplied the target, rationale and expected evidence. Review this high-risk action before execution."],
    gateLabel: ["高风险操作", "High-risk action"],
    approveLabel: ["批准并执行", "Approve and execute"],
  },
  l4_control_validation: {
    title: ["审核 L4 控制验证", "Review L4 control validation"],
    description: ["请确认是否继续验证已获得的控制能力；执行结果将绑定目标和证据。", "Confirm whether to validate the acquired control capability; results remain bound to the target and evidence."],
    gateLabel: ["L4 控制验证", "L4 control validation"],
    approveLabel: ["继续 L4 验证", "Continue L4 validation"],
  },
  l5_impact_validation: {
    title: ["审核 L5 影响验证", "Review L5 impact validation"],
    description: ["请确认是否继续影响验证。Agent 将保留完整审计记录和证据引用。", "Confirm whether to continue impact validation. The Agent will retain a complete audit and evidence trail."],
    gateLabel: ["L5 影响验证", "L5 impact validation"],
    approveLabel: ["继续 L5 验证", "Continue L5 validation"],
  },
  resume_or_fork: {
    title: ["选择恢复或分叉", "Choose resume or fork"],
    description: ["当前执行已停在可恢复检查点。你可以继续原任务，也可以保留原会话并创建独立分支。", "Execution is paused at a durable checkpoint. Resume the original mission or create an isolated branch."],
    gateLabel: ["Checkpoint 决策", "Checkpoint decision"],
    approveLabel: ["继续原任务", "Resume mission"],
  },
  evidence_claim_review: {
    title: ["复核证据结论", "Review evidence claim"],
    description: ["Evidence Judge 需要你确认当前证据是否足以支持结论，或返回 Agent 补充验证。", "Evidence Judge needs confirmation that the evidence supports the claim, or the Agent should gather more evidence."],
    gateLabel: ["证据复核", "Evidence review"],
    approveLabel: ["接受证据结论", "Accept evidence claim"],
  },
};

export function actionRequestPresentation(request: ActionRequest, L: ProductLocalizer): ActionRequestPresentation {
  const copy = GATE_COPY[request.gate_type];
  return {
    title: copy ? L(...copy.title) : L("需要人工确认", request.title || "Human review required"),
    description: copy
      ? L(...copy.description)
      : L("Agent 正在等待你的决定。展开高级详情可查看原始提议。", request.proposed_action || "The Agent is waiting for your decision."),
    gateLabel: copy ? L(...copy.gateLabel) : L("人工确认", request.gate_type || "Human review"),
    riskLabel: riskPresentation(request.risk, L),
    approveLabel: request.status === "failed"
      ? L("重试并继续", "Retry and continue")
      : copy?.approveLabel
        ? L(...copy.approveLabel)
        : L("批准并继续", "Approve and continue"),
    rejectLabel: L("拒绝并重新规划", "Reject and replan"),
    cancelLabel: L("取消请求", "Cancel request"),
  };
}

export function riskPresentation(risk: string | null | undefined, L: ProductLocalizer): string {
  const labels: Record<string, [string, string]> = {
    low: ["低风险", "Low risk"],
    medium: ["中风险", "Medium risk"],
    high: ["高风险", "High risk"],
    operator_gate: ["需要确认", "Review required"],
    high_risk_gate: ["高风险确认", "High-risk review"],
  };
  const label = labels[risk || ""];
  return label ? L(...label) : L("需要确认", risk || "Review required");
}
