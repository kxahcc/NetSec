import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { Button, Form, Select, Space, Switch } from "antd";

import { Badge, Empty, Panel } from "./ui";
import { AdvancedSection } from "./product-workspace";
import { useI18n } from "../i18n";
import { compact } from "../ui-format";
import type { AgentEvent, EvidenceReference, ReportResponse } from "../types";

type EventFeedTransport = "websocket" | "sse" | "poll";
type RunAction = (action: () => Promise<unknown> | unknown, label?: string) => void;

export function ReportPanel({
  report,
  responseLanguage,
}: {
  report: ReportResponse | null;
  responseLanguage: string;
}) {
  const { locale, t } = useI18n();
  const L = (zh: string, en: string) => (locale === "zh-CN" ? zh : en);
  return (
    <Panel title={t("report.title")} eyebrow={t("report.eyebrow")} span="span-8">
      {report ? (
        <>
          <article className="report-markdown">
            <ReactMarkdown remarkPlugins={[remarkGfm]}>{readableReportMarkdown(report, L)}</ReactMarkdown>
          </article>
          <AdvancedSection
            title={L("报告审计详情", "Report audit details")}
            description={L(
              "需要复核原始字段、指纹或完整审计表时再展开。",
              "Open when you need raw fields, fingerprints or complete audit tables.",
            )}
            className=""
          >
            <div className="summary-strip">
              <span>{L("报告", "Report")} {compact(report.report_id, 24)}</span>
              <span>{L("来源指纹", "Source fingerprint")} {compact(report.source_sha256, 16)}</span>
              <span>{L("Markdown 指纹", "Markdown fingerprint")} {compact(report.markdown_sha256, 16)}</span>
              <span>{t("agent.responseLanguage")}: {report.response_language || responseLanguage}</span>
            </div>
            <article className="report-markdown">
              <ReactMarkdown remarkPlugins={[remarkGfm]}>{report.markdown}</ReactMarkdown>
            </article>
          </AdvancedSection>
        </>
      ) : (
        <Empty>{t("report.empty")}</Empty>
      )}
    </Panel>
  );
}

function readableReportMarkdown(report: ReportResponse, L: (zh: string, en: string) => string): string {
  const sections = new Map((report.sections || []).map((section) => [section.section_id, section]));
  if (!sections.size) {
    return report.markdown;
  }

  const lines = [
    `# ${L("NetSec Agent V2 测试报告", "NetSec Agent V2 Engagement Report")}`,
    "",
    `## ${L("执行摘要", "Executive summary")}`,
    "",
    report.executive_summary || L("当前任务尚无可汇总结果。", "No engagement result is available yet."),
    "",
  ];

  const scope = sections.get("scope")?.items?.[0] || {};
  lines.push(
    `## ${L("授权范围", "Authorized scope")}`,
    "",
    `- ${L("允许范围", "Allowed roots")}: ${listValue(scope.allowed_roots)}`,
    `- ${L("风险模式", "Risk mode")}: ${localizedValue(scope.risk_mode, L)}`,
    `- ${L("拒绝规则", "Denied patterns")}: ${listValue(scope.denied_patterns)}`,
    "",
  );

  const assets = sections.get("assets")?.items || [];
  lines.push(`## ${L("资产发现路径", "Asset discovery")}`, "");
  if (assets.length) {
    lines.push(
      `| ${L("资产", "Asset")} | ${L("类型", "Type")} | ${L("状态", "Status")} | ${L("归属", "Ownership")} |`,
      "| --- | --- | --- | --- |",
      ...assets.slice(0, 30).map((item) =>
        `| ${mdCell(item.value)} | ${mdCell(localizedValue(item.type, L))} | ${mdCell(localizedValue(item.status, L))} | ${mdCell(localizedValue(item.ownership_confidence, L))} |`,
      ),
    );
  } else {
    lines.push(L("暂无资产记录。", "No asset has been recorded."));
  }
  lines.push("");

  const surface = sections.get("web_surface")?.items?.[0] || {};
  lines.push(
    `## ${L("Web 攻击面", "Web attack surface")}`,
    "",
    `- URL: ${urlListValue(surface.urls)}`,
    `- ${L("技术栈", "Technologies")}: ${listValue(surface.technologies)}`,
    `- WAF / CDN: ${listValue([surface.waf, surface.cdn].filter(Boolean))}`,
    `- ${L("管理与登录入口", "Admin and login entry points")}: ${listValue([...(arrayValue(surface.admin_interfaces)), ...(arrayValue(surface.login_interfaces))])}`,
    `- API: ${listValue(surface.api_endpoints)}`,
    "",
  );

  const findings = sections.get("web_findings")?.items || [];
  lines.push(`## ${L("安全候选与证据", "Security candidates and evidence")}`, "");
  if (findings.length) {
    lines.push(
      `| ${L("候选", "Candidate")} | ${L("类别", "Category")} | ${L("风险信号", "Risk signal")} | Evidence |`,
      "| --- | --- | --- | --- |",
      ...findings.slice(0, 30).map((item) =>
        `| ${mdCell(item.title)} | ${mdCell(localizedValue(item.category, L))} | ${mdCell(localizedValue(item.severity_signal, L))} | ${arrayValue(item.evidence_ids).length} |`,
      ),
    );
  } else {
    lines.push(L("当前没有候选漏洞；这不表示 Stage 1 失败，只表示尚无可报告的安全候选。", "No candidate finding is currently available. This does not mean Stage 1 failed."));
  }
  lines.push("");

  const hostRuns = sections.get("host_runs")?.items || [];
  lines.push(`## ${L("Host 攻击链", "Host attack chain")}`, "");
  if (hostRuns.length) {
    lines.push(
      `| ${L("目标", "Target")} | ${L("状态", "Status")} | ${L("执行", "Execution")} | ${L("证据包", "Evidence packages")} |`,
      "| --- | --- | --- | --- |",
      ...hostRuns.slice(0, 20).map((item) =>
        `| ${mdCell(item.target)} | ${mdCell(localizedValue(item.status, L))} | ${mdCell(item.execution_requested ? L("已请求", "Requested") : L("未启动", "Not started"))} | ${mdCell(item.evidence_sync_count || 0)} |`,
      ),
    );
  } else {
    lines.push(L("尚未创建 Host run。", "No Host run has been created."));
  }
  lines.push("");

  const evidence = sections.get("evidence")?.items || [];
  lines.push(
    `## ${L("证据结论", "Evidence conclusion")}`,
    "",
    evidence.length
      ? L(`已记录 ${evidence.length} 条目标绑定证据；详细引用和产物位于下方证据浏览器。`, `${evidence.length} target-bound evidence reference(s) are recorded; see the Evidence Explorer below.`)
      : L("尚无足以支持成功结论的目标绑定证据。", "No target-bound evidence currently supports a success claim."),
    "",
  );

  const remediation = sections.get("remediation")?.items || [];
  lines.push(`## ${L("修复建议与下一步", "Remediation and next steps")}`, "");
  if (remediation.length) {
    remediation.slice(0, 12).forEach((item) => lines.push(`- ${remediationText(item, L)}`));
  } else {
    lines.push(`- ${L("继续补齐资产、Web 或 Host 证据后刷新报告。", "Collect additional asset, Web or Host evidence, then refresh the report.")}`);
  }
  lines.push("", `> ${L("原始字段、指纹、就绪度、符合度与审计表已移入“报告审计详情”。", "Raw fields, fingerprints, readiness, conformance and audit tables are available in Report audit details.")}`);
  return lines.join("\n").replace(/\n{3,}/g, "\n\n").trim();
}

function urlListValue(value: unknown): string {
  const values = arrayValue(value).map((item) => String(item).trim()).filter(Boolean);
  if (!values.length) return "—";
  return values
    .map((item) => (/^https?:\/\//i.test(item) ? `<${item.replace(/[<>]/g, "")}>` : mdCell(item)))
    .join(" / ");
}

function arrayValue(value: unknown): unknown[] {
  return Array.isArray(value) ? value : value === null || value === undefined || value === "" ? [] : [value];
}

function listValue(value: unknown): string {
  const items = arrayValue(value).map((item) => String(item)).filter(Boolean);
  return items.length ? items.join("、") : "—";
}

function mdCell(value: unknown): string {
  return String(value ?? "—").replace(/\|/g, "\\|").replace(/\r?\n/g, " ").slice(0, 180);
}

function localizedValue(value: unknown, L: (zh: string, en: string) => string): string {
  const normalized = String(value ?? "").toLowerCase();
  const labels: Record<string, [string, string]> = {
    candidate: ["待确认", "Candidate"], approved: ["已批准", "Approved"], rejected: ["已拒绝", "Rejected"],
    prepared: ["已准备", "Prepared"], running: ["运行中", "Running"], succeeded: ["成功", "Succeeded"], failed: ["失败", "Failed"], cancelled: ["已取消", "Cancelled"],
    safe_mode: ["安全模式", "Safe mode"], manual_review: ["人工审核模式", "Manual review"], open_mode: ["完全放开模式", "Open mode"],
    likely_owned: ["大概率归属", "Likely owned"], confirmed: ["已确认", "Confirmed"], shared: ["共享资产", "Shared"], third_party: ["第三方", "Third party"], unknown: ["未知", "Unknown"],
    root_domain: ["根域名", "Root domain"], subdomain: ["子域名", "Subdomain"], service: ["服务", "Service"], url: ["URL", "URL"], ip: ["IP", "IP"], cidr: ["CIDR", "CIDR"], asn: ["ASN", "ASN"],
    high: ["高", "High"], medium: ["中", "Medium"], low: ["低", "Low"], critical: ["严重", "Critical"],
  };
  return labels[normalized] ? L(labels[normalized][0], labels[normalized][1]) : String(value ?? "—").replace(/_/g, " ");
}

function remediationText(item: Record<string, unknown>, L: (zh: string, en: string) => string): string {
  const driver = String(item.driver || "").toLowerCase();
  const labels: Record<string, [string, string]> = {
    stage1_missing: ["先完成已批准资产的 Web 攻击面评估，再生成修复或 Host 交接结论。", "Complete Web surface assessment for approved assets before remediation or Host handoff decisions."],
    exposure_signals: ["移除公开的调试、配置或备份入口，确认未泄露密钥，并保留证据供资产负责人复核。", "Remove public debug, configuration or backup endpoints; verify that no secrets leaked and retain evidence for owner review."],
    admin_interfaces: ["为管理入口启用强认证和 MFA，限制来源，并在深度测试前取得明确授权。", "Protect admin interfaces with strong authentication, MFA and source restrictions; obtain explicit approval before deeper testing."],
    login_interfaces: ["复核认证流程、限速、锁定策略、会话 Cookie 与凭据测试策略。", "Review authentication flow, rate limiting, lockout, session cookies and credential-testing policy."],
    api_endpoints: ["盘点 API schema 与授权边界，优先进行非破坏性的契约和访问控制检查。", "Inventory API schemas and authorization boundaries; prefer non-destructive contract and access-control checks."],
    cdn_waf_origin: ["确认源站归属；共享 CDN/WAF IP 未明确批准前不要直接交接 Host 深测。", "Confirm origin ownership and avoid direct shared CDN/WAF IP handoff until explicitly approved."],
  };
  const label = labels[driver];
  return label ? L(label[0], label[1]) : String(item.recommendation || L("继续补齐证据并复核下一步。", "Collect additional evidence and review the next step."));
}

export function AuditEventsPanel({
  events,
  eventFeedStatus,
  liveEventsEnabled,
  setLiveEventsEnabled,
  eventFeedTransport,
  setEventFeedTransport,
  eventStreamConnected,
  eventCursor,
  currentEngagementId,
  runAction,
  pollEngagementEvents,
}: {
  events: AgentEvent[];
  eventFeedStatus: {
    totalEventCount: number;
    lastNewEventCount: number;
    hasMore: boolean;
    cursorFound: boolean;
    lastPollAt: string | number | null;
    error: string;
  };
  liveEventsEnabled: boolean;
  setLiveEventsEnabled: (value: boolean) => void;
  eventFeedTransport: EventFeedTransport;
  setEventFeedTransport: (value: EventFeedTransport) => void;
  eventStreamConnected: boolean;
  eventCursor: string;
  currentEngagementId: string;
  runAction: RunAction;
  pollEngagementEvents: () => Promise<unknown> | unknown;
}) {
  const { locale, t } = useI18n();
  const L = (zh: string, en: string) => (locale === "zh-CN" ? zh : en);
  const transportLabel =
    eventFeedTransport === "websocket"
      ? eventStreamConnected
        ? L("WebSocket 已连接", "WebSocket connected")
        : "WebSocket"
      : eventFeedTransport === "sse"
        ? eventStreamConnected
          ? L("SSE 已连接", "SSE connected")
          : "SSE"
        : L("轮询", "Poll");
  const transportTone =
    eventFeedTransport !== "poll" && eventStreamConnected
      ? "ok"
      : eventFeedTransport !== "poll"
        ? "warn"
        : "neutral";

  return (
    <Panel title={t("audit.title")} eyebrow={t("audit.eyebrow")} span="span-4">
      <div className="summary-strip">
        <span>{t("audit.shown", { shown: events.length, total: eventFeedStatus.totalEventCount || events.length })}</span>
        <span>{t("audit.new", { count: eventFeedStatus.lastNewEventCount })}</span>
        <Badge tone={liveEventsEnabled && !eventFeedStatus.error ? "ok" : eventFeedStatus.error ? "danger" : "neutral"}>
          {liveEventsEnabled ? t("audit.live") : t("audit.paused")}
        </Badge>
        {eventFeedStatus.hasMore ? <Badge tone="warn">{t("audit.more")}</Badge> : null}
        {!eventFeedStatus.cursorFound ? <Badge tone="warn">{t("audit.cursorReset")}</Badge> : null}
      </div>
      <Space className="audit-event-controls" wrap>
        <Switch checked={liveEventsEnabled} onChange={setLiveEventsEnabled} />
        <span>{t("audit.liveEvents")}</span>
        <Button onClick={() => runAction(() => pollEngagementEvents(), t("error.eventPoll"))} disabled={!currentEngagementId}>
          {t("audit.pollNow")}
        </Button>
      </Space>
      <AdvancedSection title={L("事件流详情", "Event stream details")} className="report-meta-details compact compact-advanced">
        <div className="summary-strip">
          <Badge tone={transportTone}>{transportLabel}</Badge>
          <span>{eventFeedTransport.toUpperCase()}</span>
          {eventFeedStatus.lastPollAt ? <span>{t("audit.lastUpdate")} {new Date(eventFeedStatus.lastPollAt).toLocaleTimeString()}</span> : null}
        </div>
        <Form layout="vertical" className="compact-antd-form">
          <Form.Item label={L("事件流通道", "Event feed transport")}>
          <Select
            value={eventFeedTransport}
            onChange={(value) => setEventFeedTransport(value as EventFeedTransport)}
            aria-label={L("事件流通道", "Event feed transport")}
            options={[
              { value: "websocket", label: "WebSocket" },
              { value: "sse", label: "SSE" },
              { value: "poll", label: L("轮询", "Poll") },
            ]}
          />
          </Form.Item>
        </Form>
        <p className="muted">
          {L("游标", "Cursor")} {compact(eventCursor, 24) || "-"}
          {eventFeedStatus.error ? ` · ${eventFeedStatus.error}` : ""}
        </p>
      </AdvancedSection>
      <ol className="event-list">
        {events
          .slice(-12)
          .reverse()
          .map((event) => (
            <li key={event.event_id}>
              <strong>{eventLabel(event.event_type, L)}</strong>
              <span>{actorLabel(event.actor, L)}</span>
              <small>{new Date(event.created_at).toLocaleTimeString()}</small>
            </li>
          ))}
      </ol>
      {!events.length && <Empty>{t("audit.noEvents")}</Empty>}
    </Panel>
  );
}

export function EvidenceExplorerPanel({ evidenceRefs }: { evidenceRefs: EvidenceReference[] }) {
  const { locale } = useI18n();
  const L = (zh: string, en: string) => (locale === "zh-CN" ? zh : en);
  const stageCounts = evidenceRefs.reduce<Record<string, number>>((counts, ref) => {
    const stage = String(ref.stage || "unknown");
    counts[stage] = (counts[stage] || 0) + 1;
    return counts;
  }, {});
  const strongest = [...evidenceRefs].sort((left, right) => Number(right.confidence || 0) - Number(left.confidence || 0)).slice(0, 8);

  return (
    <Panel title={L("证据浏览器", "Evidence Explorer")} eyebrow={L("证据摘要", "Evidence summary")} span="span-4">
      <div className="summary-strip">
        <span>
          {evidenceRefs.length} {L("条证据", "refs")}
        </span>
        {Object.entries(stageCounts)
          .slice(0, 4)
          .map(([stage, count]) => (
            <span key={stage}>
              {stageLabel(stage, L)} {count}
            </span>
          ))}
      </div>
      {strongest.length ? (
        <div className="evidence-explorer-list">
          {strongest.map((ref) => (
            <article className="evidence-ref-card" key={ref.evidence_id}>
              <div>
                <strong>{evidenceTypeLabel(ref.evidence_type, L)}</strong>
                <small>{stageLabel(ref.stage, L)} · {targetBindingLabel(ref.target_binding, L)}</small>
              </div>
              <Badge tone={confidenceTone(ref.confidence)}>{Math.round(Number(ref.confidence || 0) * 100)}%</Badge>
              <AdvancedSection title={L("引用与产物", "Reference and artifact")} className="report-meta-details compact compact-advanced">
                <p className="muted">
                  Evidence {compact(ref.evidence_id, 26)}
                  <br />
                  {L("产物", "Artifact")} {compact(ref.artifact_uri, 74)}
                  <br />
                  {L("指纹", "Hash")} {compact(ref.artifact_hash || "-", 38)}
                </p>
              </AdvancedSection>
            </article>
          ))}
        </div>
      ) : (
        <Empty>{L("暂无证据。Agent 执行后会按阶段、目标和证据类型汇总在这里。", "No evidence yet. Agent execution will summarize evidence by stage, target and type here.")}</Empty>
      )}
    </Panel>
  );
}

function eventLabel(value: string, L: (zh: string, en: string) => string): string {
  const normalized = value.toLowerCase();
  const labels: Record<string, [string, string]> = {
    engagement_created: ["任务已创建", "Engagement created"],
    operator_intake_planned: ["Agent 已规划任务", "Agent planned the task"],
    operator_intake_committed: ["任务已确认", "Task confirmed"],
    asset_candidate_ingested: ["发现候选资产", "Candidate asset discovered"],
    asset_approved: ["资产已批准", "Asset approved"],
    asset_rejected: ["资产已拒绝", "Asset rejected"],
    web_surface_probe_completed: ["Web 探测完成", "Web probe completed"],
    handoff_preview_created: ["Host 交接包已生成", "Host handoff preview created"],
    host_run_created: ["Host run 已创建", "Host run created"],
    host_stage_materialized: ["Host 阶段已生成", "Host stage materialized"],
    host_stage_run_completed: ["Host 阶段执行完成", "Host stage run completed"],
    evidence_recorded: ["证据已记录", "Evidence recorded"],
    report_generated: ["报告已生成", "Report generated"],
    skill_draft_created: ["Skill 草稿已生成", "Skill draft created"],
    knowledge_source_imported: ["Knowledge 来源已导入", "Knowledge source imported"],
    "agent.runtime.task.created": ["任务已创建", "Task created"],
    "agent.runtime.task.updated": ["任务已更新", "Task updated"],
    "agent.runtime.session.paused": ["会话已中断", "Session interrupted"],
    "agent.runtime.session.continued": ["会话已继续", "Session continued"],
    "agent.runtime.session.forked": ["会话已分叉", "Session forked"],
    "agent_runtime.task_created": ["Agent 任务已创建", "Agent task created"],
    "agent_runtime.host_stage_materialized": ["Host proof-loop 已生成", "Host proof-loop materialized"],
    "web_surface.assessed": ["Web 探测完成", "Web surface assessed"],
    "targets.selected": ["目标已选择", "Targets selected"],
    "handoffs.previewed": ["Host 交接预览已生成", "Host handoff previewed"],
    "host_run.prepared": ["Host run 已准备", "Host run prepared"],
    "host_runs.prepared": ["Host runs 已准备", "Host runs prepared"],
    "agent.action.approved": ["人工确认已批准", "Operator action approved"],
    "agent.action.rejected": ["人工确认已拒绝", "Operator action rejected"],
    "agent.action.completed": ["人工确认已完成", "Operator action completed"],
  };
  if (labels[normalized]) return L(labels[normalized][0], labels[normalized][1]);
  return normalized.replace(/_/g, " ");
}

function stageLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, [string, string]> = {
    web_asset: ["Stage 1 Web 资产", "Stage 1 Web asset"],
    web_asset_intelligence: ["Stage 1 Web 资产", "Stage 1 Web asset"],
    host_pentest: ["Stage 2 Host 深测", "Stage 2 Host pentest"],
    command_primitive: ["Command Primitive", "Command Primitive"],
    l4: ["L4 控制证明", "L4 control proof"],
    l5: ["L5 影响证明", "L5 impact proof"],
  };
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : String(value || "-").replace(/_/g, " ");
}

function evidenceTypeLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, [string, string]> = {
    tool_output: ["工具输出", "Tool output"],
    callback: ["回连证据", "Callback"],
    readback: ["目标侧读回", "Target readback"],
    session: ["会话证据", "Session"],
    screenshot: ["截图", "Screenshot"],
    http_response: ["HTTP 响应", "HTTP response"],
    before_after: ["前后对比", "Before/after"],
  };
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : String(value || L("证据", "Evidence")).replace(/_/g, " ");
}

function targetBindingLabel(binding: Record<string, string | number | null>, L: (zh: string, en: string) => string): string {
  const target = binding.url || binding.domain || binding.host || binding.ip || binding.service || binding.run_id || binding.asset_id;
  return target ? compact(String(target), 58) : L("未绑定目标", "unbound target");
}

function confidenceTone(confidence: number): string {
  if (confidence >= 0.8) return "ok";
  if (confidence >= 0.45) return "warn";
  return "neutral";
}

function actorLabel(value: string, L: (zh: string, en: string) => string): string {
  const normalized = value.toLowerCase();
  const labels: Record<string, [string, string]> = {
    operator: ["用户", "Operator"],
    user: ["用户", "User"],
    agent: ["Agent", "Agent"],
    supervisor: ["Supervisor", "Supervisor"],
    system: ["系统", "System"],
    web_asset_agent: ["Web Asset Agent", "Web Asset Agent"],
    host_agent: ["Host Agent", "Host Agent"],
    evidence_judge: ["Evidence Judge", "Evidence Judge"],
    worker_pool: ["后台执行", "Background execution"],
    control_plane: ["控制面", "Control Plane"],
    tool_runtime: ["Tool Runtime", "Tool Runtime"],
  };
  if (labels[normalized]) return L(labels[normalized][0], labels[normalized][1]);
  return value.replace(/_/g, " ");
}
