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
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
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
        eyebrow={L("generated.deploymentValidation")}
        title={L("generated.preKaliValidation")}
        description={L("generated.checkApiDatabaseModelsKaliToolsAgentWorkerAndOfflineFlowBefore")}
        metrics={[
          { label: "API", value: healthStatus ? shortStatusLabel(healthStatus) : "-" },
          { label: L("generated.missingTools.4ad92dac"), value: String(readiness?.metrics?.missing_tool_count || 0) },
          { label: L("generated.database"), value: readiness?.metrics?.database_configured ? L("generated.ready.557e044f") : L("generated.pending.5b347fc7") },
          { label: L("generated.model"), value: readiness?.metrics?.model_configured ? L("generated.ready.557e044f") : L("generated.pending.5b347fc7") },
        ]}
        actions={
          <Space wrap>
            <Button onClick={onRefresh}>{t("common.refresh")}</Button>
            <Button type="primary" onClick={() => runAction(runOfflineFlowEval, L("generated.offlineValidationFailed"))}>
              {L("generated.runQuickValidation")}
            </Button>
          </Space>
        }
      />

      <Panel title={L("generated.deploymentEnvironment")} eyebrow="Kali" span="span-4">
        {readiness ? (
          <>
            <div className="summary-strip">
              <Badge tone={readinessTone(readiness.overall_status)}>{shortStatusLabel(readiness.overall_status)}</Badge>
              <Badge tone={readiness.ready_for_kali_execution ? "ok" : "warn"}>
                {readiness.ready_for_kali_execution ? L("generated.kaliReady") : L("generated.needsSetup.593ebdd8")}
              </Badge>
              <Badge tone={readiness.ready_for_stage2 ? "ok" : "warn"}>
                {readiness.ready_for_stage2 ? L("generated.stage2Ready") : L("generated.stage2Gated")}
              </Badge>
            </div>
            <div className="metric-grid">
              <span>{readiness.metrics.missing_tool_count || 0} {L("generated.missingTools")}</span>
              <span>{readiness.metrics.knowledge_source_count || 0} Knowledge</span>
              <span>{readiness.metrics.skill_draft_count || 0} {L("generated.skillDrafts")}</span>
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
                <Empty>{L("generated.requiredToolsAreVisibleOnPath")}</Empty>
              ) : null}
            </div>
          </>
        ) : (
          <Empty>{L("generated.createOrSelectAnEngagementToValidateKali")}</Empty>
        )}
      </Panel>

      <AdvancedSection
        title={L("generated.advancedDiagnostics")}
        description={L("generated.openThisWhenMigratingOrTroubleshootingNormalTestingOnlyNeedsTheDeployment")}
        className="span-8"
      >
        <div className="diagnostic-card-grid">
          <section className="settings-card compact">
            <div className="settings-section-head">
              <div>
                <p className="eyebrow">{L("generated.offlineValidation")}</p>
                <h3>{L("generated.flowSmokeTest")}</h3>
              </div>
              <Badge tone={flowEval ? readinessTone(flowEval.status) : "neutral"}>{flowEval ? shortStatusLabel(flowEval.status) : L("generated.notRun")}</Badge>
            </div>
            <Button type="primary" onClick={() => runAction(runOfflineFlowEval, L("generated.offlineValidationFailed"))}>
              {L("generated.runQuickValidation")}
            </Button>
            {flowEval ? (
              <div className="soft-result-card">
                <span>{flowEval.summary}</span>
                <small>
                  {flowEval.steps.length} {L("generated.steps")} / {flowEval.metrics.assertion_count || 0} {L("generated.assertions")}
                </small>
              </div>
            ) : (
              <Empty>{L("generated.noOfflineValidationHasBeenRunInThisBrowserSession")}</Empty>
            )}
          </section>

          <section className="settings-card compact">
            <div className="settings-section-head">
              <div>
                <p className="eyebrow">SDD</p>
                <h3>{L("generated.conformance")}</h3>
              </div>
              <Badge tone={conformance ? readinessTone(conformance.overall_status) : "neutral"}>{conformance ? `${conformance.alignment_score}%` : L("generated.notGenerated")}</Badge>
            </div>
            {conformance ? (
              <div className="soft-result-card">
                <span>{conformance.summary}</span>
                {conformance.top_gaps.slice(0, 3).map((gap) => (
                  <small key={gap}>{compact(gap, 110)}</small>
                ))}
              </div>
            ) : (
              <Empty>{L("generated.selectAnEngagementToInspectAlignmentWithTheV2Design")}</Empty>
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
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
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
  const known: Record<string, string> = {
    subfinder: "validation.install.subfinder",
    amass: "validation.install.amass",
    nmap: "validation.install.nmap",
    naabu: "validation.install.naabu",
    rustscan: "validation.install.rustscan",
    fscan: "validation.install.fscan",
    "pd-httpx": "validation.install.httpx",
    katana: "validation.install.katana",
    nuclei: "validation.install.nuclei",
    whatweb: "validation.install.whatweb",
    msfconsole: "validation.install.msfconsole",
  };
  return L(known[normalized] || "validation.install.generic", { tool });
}
