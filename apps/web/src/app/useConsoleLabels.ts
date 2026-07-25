import { RISK_MODE_LABELS } from "../app-support";

type Locale = "zh-CN" | "en-US" | string;

export function useConsoleLabels(locale: Locale) {
  const language = locale === "zh-CN" ? "zh-CN" : "en-US";

  const riskModeLabel = (mode?: string | null) => {
    if (!mode || mode === "auto") {
      return RISK_MODE_LABELS.manual_review[language] || RISK_MODE_LABELS.manual_review["en-US"];
    }
    return RISK_MODE_LABELS[mode]?.[language] || mode;
  };

  const intakeStartPhaseLabel = (phase?: string | null) => {
    const value = phase || "auto";
    const zh: Record<string, string> = {
      auto: "由 Agent 判断",
      asset_discovery: "资产发现",
      scope_confirmation: "Scope 确认",
      asset_review: "资产审核",
      web_surface_assessment: "Web/API 攻击面识别",
      stage2_handoff: "Host 交接",
      host_pentest_direct_review: "Host 深测起点",
      host_run_start: "Host 运行准备",
      host_pentest_running: "Host 深测执行",
      proof_loop: "证据验证循环",
      command_primitive: "Command Primitive 验证",
      report: "报告生成",
    };
    const en: Record<string, string> = {
      auto: "Agent decides",
      asset_discovery: "Asset discovery",
      scope_confirmation: "Scope confirmation",
      asset_review: "Asset review",
      web_surface_assessment: "Web/API surface assessment",
      stage2_handoff: "Host handoff",
      host_pentest_direct_review: "Host pentest start",
      host_run_start: "Host run start",
      host_pentest_running: "Host pentest running",
      proof_loop: "Proof loop",
      command_primitive: "Command Primitive validation",
      report: "Reporting",
    };
    return language === "zh-CN" ? zh[value] || value.replace(/_/g, " ") : en[value] || value.replace(/_/g, " ");
  };

  const shortStatusLabel = (value?: string | null) => {
    const status = value || "";
    if (language !== "zh-CN") {
      return status || "unknown";
    }
    const zh: Record<string, string> = {
      configured: "已配置",
      missing: "未配置",
      ok: "正常",
      ready: "就绪",
      warning: "需处理",
      warn: "需处理",
      blocked: "阻塞",
      disabled: "关闭",
      enabled: "开启",
      pending: "待处理",
      planned: "已规划",
      prepared: "已准备",
      active: "执行中",
      running: "运行中",
      waiting_user: "等待确认",
      waiting_operator: "等待确认",
      paused: "已暂停",
      completed: "已完成",
      succeeded: "已完成",
      failed: "失败",
      error: "异常",
      cancelled: "已取消",
      approved: "已批准",
      rejected: "已拒绝",
      not_started: "未开始",
      unavailable: "不可用",
      runtime_config: "运行配置",
    };
    return zh[status] || status || "未知";
  };

  return {
    riskModeLabel,
    intakeStartPhaseLabel,
    shortStatusLabel,
  };
}
