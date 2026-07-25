import { Button, Space } from "antd";

import { AdvancedSection, WorkspaceOverview } from "../../components/product-workspace";
import { Badge, Empty, Panel } from "../../components/ui";
import type { ConformanceReportResponse, FlowEvalResponse, ReadinessResponse } from "../../types";
import { compact } from "../../ui-format";

type RunAction = (action: () => Promise<unknown> | unknown, label?: string) => void;

export function ValidationPage({
  L,
  t,
  healthStatus,
  readiness,
  conformance,
  flowEval,
  onRefresh,
  runAction,
  runOfflineFlowEval,
  readinessTone,
  shortStatusLabel,
}: {
  L: (zh: string, en: string) => string;
  t: (key: string) => string;
  healthStatus: string;
  readiness: ReadinessResponse | null;
  conformance: ConformanceReportResponse | null;
  flowEval: FlowEvalResponse | null;
  onRefresh: () => void;
  runAction: RunAction;
  runOfflineFlowEval: () => Promise<unknown> | unknown;
  readinessTone: (status?: string) => string;
  shortStatusLabel: (value?: string | null) => string;
}) {
  return (
    <>
      <WorkspaceOverview
        eyebrow={L("部署验证", "Deployment validation")}
        title={L("Kali 迁移前检查", "Pre-Kali validation")}
        description={L(
          "集中检查 API、数据库、模型、Kali 工具、后台执行和离线流程，帮助迁移到 Kali 后快速定位环境问题。",
          "Check API, database, models, Kali tools, background execution and offline flow before moving to Kali.",
        )}
        metrics={[
          { label: "API", value: healthStatus ? shortStatusLabel(healthStatus) : "-" },
          { label: L("缺失工具", "Missing tools"), value: String(readiness?.metrics?.missing_tool_count || 0) },
          { label: L("数据库", "Database"), value: readiness?.metrics?.database_configured ? L("已配置", "Ready") : L("待配置", "Pending") },
          { label: L("模型", "Model"), value: readiness?.metrics?.model_configured ? L("已配置", "Ready") : L("待配置", "Pending") },
        ]}
        actions={
          <Space wrap>
            <Button onClick={onRefresh}>{t("common.refresh")}</Button>
            <Button type="primary" onClick={() => runAction(runOfflineFlowEval, L("离线验证失败", "Offline validation failed"))}>
              {L("运行快速验证", "Run quick validation")}
            </Button>
          </Space>
        }
      />

      <Panel title={L("部署环境检查", "Deployment environment")} eyebrow="Kali" span="span-4">
        {readiness ? (
          <>
            <div className="summary-strip">
              <Badge tone={readinessTone(readiness.overall_status)}>{shortStatusLabel(readiness.overall_status)}</Badge>
              <Badge tone={readiness.ready_for_kali_execution ? "ok" : "warn"}>
                {readiness.ready_for_kali_execution ? L("Kali 可执行", "Kali ready") : L("需要配置", "Needs setup")}
              </Badge>
              <Badge tone={readiness.ready_for_stage2 ? "ok" : "warn"}>
                {readiness.ready_for_stage2 ? L("Stage 2 可执行", "Stage 2 ready") : L("Stage 2 待配置", "Stage 2 gated")}
              </Badge>
            </div>
            <div className="metric-grid">
              <span>{readiness.metrics.missing_tool_count || 0} {L("缺失工具", "missing tools")}</span>
              <span>{readiness.metrics.knowledge_source_count || 0} Knowledge</span>
              <span>{readiness.metrics.skill_draft_count || 0} {L("Skill 草稿", "Skill drafts")}</span>
            </div>
            <div className="compact-list">
              {readiness.install_hints
                .filter((hint) => !hint.present)
                .slice(0, 8)
                .map((hint) => (
                  <p key={hint.tool}>
                    <strong>{hint.tool}</strong>
                    <span>{localizedInstallHint(hint.tool, hint.install_hint || hint.verify_command, L)}</span>
                  </p>
                ))}
              {!readiness.install_hints.some((hint) => !hint.present) ? (
                <Empty>{L("必要工具已在 PATH 中可见。", "Required tools are visible on PATH.")}</Empty>
              ) : null}
            </div>
          </>
        ) : (
          <Empty>{L("创建或选择任务后可检查 Kali 环境。", "Create or select an engagement to validate Kali.")}</Empty>
        )}
      </Panel>

      <AdvancedSection
        title={L("高级诊断", "Advanced diagnostics")}
        description={L(
          "迁移或排查问题时再展开。日常测试只需要先确认部署环境检查通过。",
          "Open this when migrating or troubleshooting. Normal testing only needs the deployment checks above.",
        )}
        className="span-8"
      >
        <div className="diagnostic-card-grid">
          <section className="settings-card compact">
            <div className="settings-section-head">
              <div>
                <p className="eyebrow">{L("离线验证", "Offline validation")}</p>
                <h3>{L("流程冒烟", "Flow smoke test")}</h3>
              </div>
              <Badge tone={flowEval ? readinessTone(flowEval.status) : "neutral"}>{flowEval ? shortStatusLabel(flowEval.status) : L("未运行", "not run")}</Badge>
            </div>
            <Button type="primary" onClick={() => runAction(runOfflineFlowEval, L("离线验证失败", "Offline validation failed"))}>
              {L("运行快速验证", "Run quick validation")}
            </Button>
            {flowEval ? (
              <div className="soft-result-card">
                <span>{flowEval.summary}</span>
                <small>
                  {flowEval.steps.length} {L("步骤", "steps")} / {flowEval.metrics.assertion_count || 0} {L("断言", "assertions")}
                </small>
              </div>
            ) : (
              <Empty>{L("本浏览器会话尚未运行离线验证。", "No offline validation has been run in this browser session.")}</Empty>
            )}
          </section>

          <section className="settings-card compact">
            <div className="settings-section-head">
              <div>
                <p className="eyebrow">SDD</p>
                <h3>{L("实现一致性", "Conformance")}</h3>
              </div>
              <Badge tone={conformance ? readinessTone(conformance.overall_status) : "neutral"}>{conformance ? `${conformance.alignment_score}%` : L("未生成", "not generated")}</Badge>
            </div>
            {conformance ? (
              <div className="soft-result-card">
                <span>{conformance.summary}</span>
                {conformance.top_gaps.slice(0, 3).map((gap) => (
                  <small key={gap}>{compact(gap, 110)}</small>
                ))}
              </div>
            ) : (
              <Empty>{L("选择任务后可查看与 V2 目标设计的一致性。", "Select an engagement to inspect alignment with the V2 design.")}</Empty>
            )}
          </section>
        </div>
      </AdvancedSection>
    </>
  );
}

function localizedInstallHint(
  tool: string,
  hint: string,
  L: (zh: string, en: string) => string,
): string {
  const normalized = tool.toLowerCase();
  const zh: Record<string, string> = {
    subfinder: "请通过固定版本发布包或 go install 安装 ProjectDiscovery subfinder。",
    amass: "请通过 Kali apt 或固定版本发布包安装 OWASP Amass。",
    httpx: "请安装 ProjectDiscovery httpx，并避免误装同名 Python 软件包。",
    tlsx: "请通过固定版本发布包或 go install 安装 ProjectDiscovery tlsx。",
    wafw00f: "请通过 Kali apt 或 pipx 安装 wafw00f。",
    cdncheck: "请通过固定版本发布包或 go install 安装 ProjectDiscovery cdncheck。",
    katana: "请安装 ProjectDiscovery katana，用于受控的 URL 与路径爬取。",
    nuclei: "请安装 ProjectDiscovery nuclei，并维护已审核的安全模板。",
    naabu: "请安装 ProjectDiscovery naabu，用于授权范围内的端口发现。",
    nmap: "请通过 Kali apt 安装 nmap。",
    rustscan: "请通过 Kali apt、Cargo 或固定版本发布包安装 rustscan。",
    fscan: "请从已审核的发布版本安装 fscan，并将可执行文件加入 PATH。",
    masscan: "请通过 Kali apt 安装 masscan；实际速率仍由任务配额控制。",
    whatweb: "请通过 Kali apt 安装 whatweb，用于辅助 Web 指纹识别。",
    msfconsole: "请通过 Kali apt 安装 metasploit-framework，并完成本地 RPC 配置。",
  };
  return L(zh[normalized] || `请安装 ${tool}，并确认其可执行文件位于 PATH。`, hint);
}
