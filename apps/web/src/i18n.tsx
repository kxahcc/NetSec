import { createContext, useContext, useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";

export type Locale = "zh-CN" | "en-US";

const STORAGE_KEY = "netsec.v2.locale";

const DICTIONARY: Record<Locale, Record<string, string>> = {
  "zh-CN": {
    "app.title": "NetSec Agent V2",
    "app.subtitle": "用自然语言创建授权测试任务，让 Agent 发现资产、分析攻击面、推进验证，并把证据、决策和报告留在同一个工作台。",
    "language.label": "界面语言",
    "language.zh": "中文",
    "language.en": "English",

    "nav.label": "NetSec Agent 工作区导航",
    "nav.product": "操作控制台",
    "nav.backToCockpit": "回到 Agent",
    "nav.cockpit": "Agent 对话",
    "nav.cockpit.desc": "输入域名、URL、CIDR、IP 或端口，让 Agent 先规划。",
    "nav.scope": "授权边界",
    "nav.scope.desc": "创建或选择授权项目，维护 Scope、风险模式和测试配额。",
    "nav.assets": "资产与 Web 攻击面",
    "nav.assets.desc": "Stage 1 资产、Web/API 攻击面、候选发现、Scope 审批和 Host 交接。",
    "nav.runtime": "任务中心",
    "nav.runtime.desc": "管理任务、Agent 会话、阶段状态、暂停、继续、分叉和待确认事项。",
    "nav.knowledge": "Knowledge",
    "nav.knowledge.desc": "管理 Knowledge Gateway、网页引用、索引、版本和回滚。",
    "nav.skills": "Skills",
    "nav.skills.desc": "推荐、加载、生成草稿、评测、审核、发布并跨任务复用 Skills。",
    "nav.host": "Host 深测",
    "nav.host.desc": "Stage 2 Host run、proof-loop、Command Primitive、checkpoint、恢复与分叉。",
    "nav.reports": "报告与证据",
    "nav.reports.desc": "Evidence Explorer、审计轨迹、Markdown 报告、版本和导出。",
    "nav.validation": "部署验证",
    "nav.validation.desc": "Kali 工具、服务、数据库、模型和离线流程检查。",
    "nav.settings": "设置",
    "nav.settings.desc": "模型、API Key、MCP、Knowledge 数据库、Kali 工具、后台执行和风险策略。",
    "nav.settings.model": "授权边界设置",
    "nav.settings.model.desc": "授权项目、Scope、风险模式和配额。",
    "nav.settings.validation": "部署与环境",
    "nav.settings.validation.desc": "Kali 工具、后台执行、数据库、服务和离线一致性验证。",

    "workspace.current": "当前工作区",
    "common.refresh": "刷新",

    "field.optionalEngagementId": "可选授权项目 ID",
    "field.optionalEngagementId.placeholder": "留空则自动生成稳定 ID",
    "field.startPhase": "起始阶段",
    "field.riskMode": "风险模式",
    "field.autonomy": "自治策略",
    "field.skillLoading": "Skill 加载",
    "field.knowledgeOn": "Knowledge 已启用",
    "field.memoryCache": "记忆与缓存",

    "debug.planStructure": "查看计划结构",

    "panel.scope.title": "授权边界与配额",
    "panel.scope.eyebrow": "Scope",
    "panel.flow.title": "流程状态",
    "panel.flow.eyebrow": "Supervisor 指引",
    "panel.framework.title": "Agent 框架图",
    "panel.framework.eyebrow": "LangGraph 状态与 Checkpoint",
    "panel.runtime.title": "任务中心",
    "panel.runtime.eyebrow": "任务、会话与上下文窗口",
    "panel.memory.title": "会话记忆",
    "panel.memory.eyebrow": "派生记忆与标注",
    "panel.conformance.title": "实现一致性",
    "panel.conformance.eyebrow": "预期与当前实现",
    "panel.flowEval.title": "离线流程评测",
    "panel.flowEval.eyebrow": "开发验证",
    "panel.readiness.title": "部署环境检查",
    "panel.readiness.eyebrow": "Kali 验证",
    "panel.assets.title": "资产与 Web 攻击面",
    "panel.assets.eyebrow": "Stage 1",
    "panel.webAssessment.title": "Web 评估",
    "panel.webAssessment.eyebrow": "攻击面与候选发现",
    "panel.actions.title": "Agent 动作队列",
    "panel.actions.eyebrow": "需要用户处理的动作",

    "cockpit.decisionTrace": "Agent 决策轨迹",
    "cockpit.decisionSpace": "可选路径",
    "cockpit.trace": "轨迹",
    "cockpit.repairHint": "修复提示",
    "cockpit.nextActions": "下一步操作",
    "cockpit.plannedActionNote": "这是控制面计划动作，不会自动执行目标侧工具。",
    "cockpit.owner": "决策方",
    "cockpit.confidence": "置信度",
    "cockpit.port": "端口",
    "cockpit.route": "路径",
    "cockpit.advanced": "高级运行设置",
    "cockpit.emptyGuide": "输入授权目标后先让 Agent 规划。你可以在确认卡片中调整 Scope、模型和 Skills；规划阶段不会自动运行目标侧工具。",
    "cockpit.title": "Agent 对话",
    "cockpit.eyebrow": "自然语言入口",
    "cockpit.promptLabel": "告诉 NetSec Agent 要测试什么",
    "cockpit.plan": "让 Agent 规划",
    "cockpit.commit": "确认并创建任务",
    "cockpit.useUrlExample": "使用 URL 示例",
    "cockpit.placeholder": "例如：对 example.com 做授权外部入口测试；测试 10.10.10.5:8080；或从 192.168.1.0/24 发现 Web 攻击面",
    "cockpit.targets": "识别出的目标",
    "cockpit.decisions": "用户决策点",
    "cockpit.noTargets": "尚未识别出目标提示。",
    "cockpit.blockers": "阻塞项：",
    "cockpit.warnings": "提醒：",
    "cockpit.required": "必需",
    "cockpit.knowledge": "Knowledge",
    "cockpit.search": "联网上下文",
    "cockpit.skills": "Skills",
    "cockpit.cacheOn": "缓存开启",
    "cockpit.cacheOff": "缓存关闭",
    "cockpit.planned": "已规划 {phase}：{targets} 个目标提示，{seeds} 个种子候选。",
    "cockpit.restored": "已恢复任务会话与最新阶段状态。",
    "cockpit.committed": "入口方案已确认：{goal}",

    "notice.ready": "就绪。",
    "notice.knowledge": "导入或刷新运行时知识源，维护系统 Knowledge。",
    "notice.skill": "Web assessment 可用后推荐已批准 Skills。",
    "notice.handoff": "批准 Stage2-ready 资产后预览 handoff。",
    "notice.intake": "描述域名、CIDR、ASN、URL、IP 或 host:port，Agent 会生成可审查的起点方案。",
    "notice.guidance": "加载运行指引，查看当前 Agent 可执行范围和需要人工确认的位置。",
    "notice.memory": "Conversation memory 按当前任务与会话分支隔离。",
    "quota.reason": "用户复核后调整当前运行配额。",

    "header.noEngagement": "未选择授权项目",
    "header.working": "执行中",
    "header.ready": "就绪",

    "report.title": "报告",
    "report.eyebrow": "统一输出",
    "report.source": "来源",
    "report.markdown": "Markdown",
    "report.empty": "创建任务后即可预览报告。",

    "audit.title": "审计事件",
    "audit.eyebrow": "追加式实时轨迹",
    "audit.liveEvents": "实时事件",
    "audit.pollNow": "立即轮询",
    "audit.noEvents": "暂无事件。",
    "audit.shown": "已显示 {shown} / 共 {total}",
    "audit.new": "{count} 条新增",
    "audit.live": "实时",
    "audit.paused": "暂停",
    "audit.more": "更多",
    "audit.cursorReset": "游标重置",
    "audit.lastUpdate": "最近更新",

    "agent.responseLanguage": "Agent 输出语言",
    "agent.languageHint": "LLM 中间摘要、用户问题和报告叙述会跟随当前语言；工具名、证据 ID、命令和协议字段保持原值。",

    "runtime.decision": "运行时决策",
    "runtime.problem": "{count} 个问题",
    "runtime.retry": "{count} 个重试线索",
    "runtime.needsReview": "需要复核",

    "error.planIntake": "Intake 规划失败",
    "error.commitIntake": "Intake 确认失败",
    "error.createEngagement": "创建授权项目失败",
    "error.eventPoll": "事件轮询失败",
  },
  "en-US": {
    "app.title": "NetSec Agent V2",
    "app.subtitle": "Create authorized testing tasks in natural language, let the Agent discover assets, reason over attack surface, advance validation, and keep evidence, decisions and reports in one workspace.",
    "language.label": "Language",
    "language.zh": "Chinese",
    "language.en": "English",

    "nav.label": "NetSec Agent workspace navigation",
    "nav.product": "Operator Console",
    "nav.backToCockpit": "Back to Agent",
    "nav.cockpit": "Agent Chat",
    "nav.cockpit.desc": "Describe a domain, URL, CIDR, IP or port and let the Agent plan first.",
    "nav.scope": "Engagement Scope",
    "nav.scope.desc": "Create or select engagements and maintain authorized scope, risk mode and quotas.",
    "nav.assets": "Assets & Web Surface",
    "nav.assets.desc": "Stage 1 assets, Web/API surface, candidate findings, scope approval and Host handoff.",
    "nav.runtime": "Task Center",
    "nav.runtime.desc": "Manage Agent missions, conversations, stage status, pause, continue, forks and pending decisions.",
    "nav.knowledge": "Knowledge",
    "nav.knowledge.desc": "Manage Knowledge Gateway, webpage citations, indexing, versions and rollback.",
    "nav.skills": "Skills",
    "nav.skills.desc": "Recommend, load, draft, evaluate, review, publish and reuse Skills across tasks.",
    "nav.host": "Host Pentest",
    "nav.host.desc": "Stage 2 Host runs, proof-loop, Command Primitive, checkpoints, recovery and forks.",
    "nav.reports": "Reports & Evidence",
    "nav.reports.desc": "Evidence Explorer, audit trail, Markdown reports, versions and export.",
    "nav.validation": "Deployment Validation",
    "nav.validation.desc": "Kali tools, services, database, models and offline flow checks.",
    "nav.settings": "Settings",
    "nav.settings.desc": "Models, API keys, MCP, Knowledge database, Kali tools, background execution and risk policy.",
    "nav.settings.model": "Scope Settings",
    "nav.settings.model.desc": "Engagement, scope, risk mode and quotas.",
    "nav.settings.validation": "Deployment & Environment",
    "nav.settings.validation.desc": "Kali tools, background execution, database, services and offline conformance checks.",

    "workspace.current": "Current workspace",
    "common.refresh": "Refresh",

    "field.optionalEngagementId": "Optional engagement ID",
    "field.optionalEngagementId.placeholder": "blank = stable generated ID",
    "field.startPhase": "Start phase",
    "field.riskMode": "Risk mode",
    "field.autonomy": "Autonomy",
    "field.skillLoading": "Skill loading",
    "field.knowledgeOn": "Knowledge enabled",
    "field.memoryCache": "Memory & cache",

    "debug.planStructure": "View plan structure",

    "panel.scope.title": "Engagement Scope & Quotas",
    "panel.scope.eyebrow": "Scope",
    "panel.flow.title": "Flow State",
    "panel.flow.eyebrow": "Supervisor guidance",
    "panel.framework.title": "Agent Framework Graph",
    "panel.framework.eyebrow": "LangGraph state and checkpoints",
    "panel.runtime.title": "Task Center",
    "panel.runtime.eyebrow": "Tasks, sessions and context window",
    "panel.memory.title": "Conversation Memory",
    "panel.memory.eyebrow": "Derived memory and annotation",
    "panel.conformance.title": "Conformance",
    "panel.conformance.eyebrow": "Expected vs implemented",
    "panel.flowEval.title": "Offline Flow Eval",
    "panel.flowEval.eyebrow": "Development validation",
    "panel.readiness.title": "Deployment environment",
    "panel.readiness.eyebrow": "Kali validation",
    "panel.assets.title": "Assets & Web Surface",
    "panel.assets.eyebrow": "Stage 1",
    "panel.webAssessment.title": "Web Assessment",
    "panel.webAssessment.eyebrow": "Surface and findings",
    "panel.actions.title": "Agent Actions",
    "panel.actions.eyebrow": "Operator action queue",

    "cockpit.decisionTrace": "Agent decision trace",
    "cockpit.decisionSpace": "Decision space",
    "cockpit.trace": "Trace",
    "cockpit.repairHint": "Repair hint",
    "cockpit.nextActions": "Next actions",
    "cockpit.plannedActionNote": "This is a planned control-plane action, not automatic target-facing execution.",
    "cockpit.owner": "Owner",
    "cockpit.confidence": "Confidence",
    "cockpit.port": "Port",
    "cockpit.route": "Route",
    "cockpit.advanced": "Advanced run settings",
    "cockpit.emptyGuide": "Enter an authorized target, then let the Agent plan. You can adjust scope, model and Skills in confirmation cards; planning never runs target-facing tools automatically.",
    "cockpit.title": "Agent Chat",
    "cockpit.eyebrow": "Natural-language start",
    "cockpit.promptLabel": "Tell NetSec Agent what to test",
    "cockpit.plan": "Plan with Agent",
    "cockpit.commit": "Confirm and create task",
    "cockpit.useUrlExample": "Use URL example",
    "cockpit.placeholder": "e.g. assess example.com as an authorized external entry; test 10.10.10.5:8080; or discover Web attack surface from 192.168.1.0/24",
    "cockpit.targets": "Inferred targets",
    "cockpit.decisions": "Operator decisions",
    "cockpit.noTargets": "No target hint extracted.",
    "cockpit.blockers": "Blockers:",
    "cockpit.warnings": "Warnings:",
    "cockpit.required": "required",
    "cockpit.knowledge": "Knowledge",
    "cockpit.search": "Network context",
    "cockpit.skills": "Skills",
    "cockpit.cacheOn": "cache on",
    "cockpit.cacheOff": "cache off",
    "cockpit.planned": "Planned {phase}: {targets} target hint(s), {seeds} seed candidate(s).",
    "cockpit.restored": "Restored the task conversation and latest stage state.",
    "cockpit.committed": "Operator intake committed: {goal}",

    "notice.ready": "Ready.",
    "notice.knowledge": "Import or refresh runtime knowledge sources to manage the Knowledge catalog.",
    "notice.skill": "Recommend approved Skills after a Web assessment is available.",
    "notice.handoff": "Preview handoff after approving Stage2-ready assets.",
    "notice.intake": "Describe a domain, CIDR, ASN, URL, IP, or host:port. The Agent will create a reviewable starting point.",
    "notice.guidance": "Load guidance to inspect the current Agent autonomy envelope and operator gates.",
    "notice.memory": "Conversation memory is isolated to the active mission and conversation branch.",
    "quota.reason": "Adjust active runtime quotas after operator review.",

    "header.noEngagement": "No engagement selected",
    "header.working": "Working",
    "header.ready": "Ready",

    "report.title": "Report",
    "report.eyebrow": "Unified output",
    "report.source": "Source",
    "report.markdown": "Markdown",
    "report.empty": "Create an Engagement to preview a report.",

    "audit.title": "Audit events",
    "audit.eyebrow": "Append-only live trail",
    "audit.liveEvents": "Live events",
    "audit.pollNow": "Poll now",
    "audit.noEvents": "No event yet.",
    "audit.shown": "{shown} shown / {total} total",
    "audit.new": "{count} new",
    "audit.live": "Live",
    "audit.paused": "Paused",
    "audit.more": "More",
    "audit.cursorReset": "Cursor reset",
    "audit.lastUpdate": "Last update",

    "agent.responseLanguage": "Agent response language",
    "agent.languageHint": "LLM intermediate summaries, operator questions and report narrative follow this language; tool names, evidence IDs, commands and protocol fields stay unchanged.",

    "runtime.decision": "Runtime decision",
    "runtime.problem": "{count} problem(s)",
    "runtime.retry": "{count} retry cue(s)",
    "runtime.needsReview": "Needs review",

    "error.planIntake": "Plan intake failed",
    "error.commitIntake": "Commit intake failed",
    "error.createEngagement": "Create engagement failed",
    "error.eventPoll": "Event poll failed",
  },
};

type I18nContextValue = {
  locale: Locale;
  responseLanguage: Locale;
  setLocale: (locale: Locale) => void;
  t: (key: string, vars?: Record<string, string | number | boolean>) => string;
};

const I18nContext = createContext<I18nContextValue | null>(null);

export function LanguageProvider({ children }: { children: ReactNode }) {
  const [locale, setLocaleState] = useState<Locale>(() => readStoredLocale());

  useEffect(() => {
    document.documentElement.lang = locale;
    window.localStorage.setItem(STORAGE_KEY, locale);
  }, [locale]);

  const value = useMemo<I18nContextValue>(
    () => ({
      locale,
      responseLanguage: locale,
      setLocale: setLocaleState,
      t: (key, vars) => interpolate(DICTIONARY[locale][key] || DICTIONARY["en-US"][key] || key, vars),
    }),
    [locale],
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nContextValue {
  const value = useContext(I18nContext);
  if (!value) {
    throw new Error("useI18n must be used inside LanguageProvider");
  }
  return value;
}

export function defaultIntakeMessage(locale: Locale): string {
  if (locale === "zh-CN") {
    return "请对 example.com 做授权外部入口测试，先做子域名和 Web/API 攻击面识别，再由我确认目标后进入 Host 深测。";
  }
  return "Assess example.com as an authorized external entry. Start with subdomain and Web/API attack-surface intelligence, then let me confirm targets before Host deep testing.";
}

export function defaultUrlExampleMessage(locale: Locale): string {
  if (locale === "zh-CN") {
    return "测试 http://example.test:8080/admin，先识别 Web 技术栈、后台入口和 API 暴露面，再由我决定是否进入 Host 深测。";
  }
  return "Test http://example.test:8080/admin. Identify the Web technology stack, admin entry and API exposure first, then let me decide whether to enter Host deep testing.";
}

function readStoredLocale(): Locale {
  if (typeof window === "undefined") {
    return "zh-CN";
  }
  const stored = window.localStorage.getItem(STORAGE_KEY);
  if (stored === "zh-CN" || stored === "en-US") {
    return stored;
  }
  return window.navigator.language.toLowerCase().startsWith("en") ? "en-US" : "zh-CN";
}

function interpolate(template: string, vars: Record<string, string | number | boolean> = {}): string {
  return Object.entries(vars).reduce((text, [key, value]) => text.replaceAll(`{${key}}`, String(value)), template);
}
