import type { Dispatch, SetStateAction } from "react";
import { Button, Checkbox, Form, Input, Space } from "antd";
import { AdvancedSection, WorkspaceOverview } from "../../components/product-workspace";
import { Badge, Empty, Panel } from "../../components/ui";
import type { Asset, AssetGraphResponse, HostRunRecord, WebAssessmentResponse } from "../../types";
import { compact } from "../../ui-format";
import { AssetGraphViz } from "../../visuals";

type AssetFormState = {
  assetType: string;
  value: string;
  riskFlag: string;
};

type RunAction = (action: () => Promise<unknown> | unknown, label?: string) => void;

export function AssetsPage({
  L,
  t,
  assets,
  assetGraph,
  selectedAssetIds,
  webAssessment,
  hostRuns,
  handoffPreview: _handoffPreview,
  notice,
  assetForm,
  setAssetForm,
  onRefresh,
  onOpenHost,
  runAction,
  toggleAsset,
  runPassiveDiscovery,
  approveSelectedAssets,
  rejectSelectedAssets,
  runWebSurfaceProbe,
  previewHandoff,
  prepareHostRuns,
  ingestCandidateAsset,
  shortStatusLabel,
}: {
  L: (zh: string, en: string) => string;
  t: (key: string) => string;
  assets: Asset[];
  assetGraph: AssetGraphResponse | null;
  selectedAssetIds: string[];
  webAssessment: WebAssessmentResponse | null;
  hostRuns: HostRunRecord[];
  handoffPreview: string;
  notice: string;
  assetForm: AssetFormState;
  setAssetForm: Dispatch<SetStateAction<AssetFormState>>;
  onRefresh: () => void;
  onOpenHost: () => void;
  runAction: RunAction;
  toggleAsset: (assetId: string) => void;
  runPassiveDiscovery: () => Promise<unknown> | unknown;
  approveSelectedAssets: () => Promise<unknown> | unknown;
  rejectSelectedAssets: () => Promise<unknown> | unknown;
  runWebSurfaceProbe: () => Promise<unknown> | unknown;
  previewHandoff: () => Promise<unknown> | unknown;
  prepareHostRuns: () => Promise<unknown> | unknown;
  ingestCandidateAsset: () => Promise<unknown> | unknown;
  shortStatusLabel: (status?: string) => string;
}) {
  const candidateCount = assets.filter((asset) => asset.status === "candidate").length;
  const approvedCount = assets.filter((asset) => asset.status === "approved" || Boolean(asset.approved_at)).length;
  const selectedAssets = assets.filter((asset) => selectedAssetIds.includes(asset.asset_id));
  const selectedApprovedCount = selectedAssets.filter((asset) => asset.status === "approved" || Boolean(asset.approved_at)).length;
  const selectedAllApproved = Boolean(selectedAssetIds.length && selectedApprovedCount === selectedAssetIds.length);
  const directHostSelection = Boolean(
    selectedAssets.length && selectedAssets.every((asset) => ["ip", "service"].includes(asset.asset_type)),
  );
  const selectedHostRuns = hostRuns.filter((run) => selectedAssetIds.includes(run.handoff.target.asset_id));
  const activeHostAssetIds = new Set(
    selectedHostRuns
      .filter((run) => !["failed", "succeeded", "cancelled"].includes(run.status))
      .map((run) => run.handoff.target.asset_id),
  );
  const allSelectedHaveHostRuns = Boolean(
    selectedAssetIds.length && selectedAssetIds.every((assetId) => activeHostAssetIds.has(assetId)),
  );
  const findingCount = webAssessment?.candidate_findings?.length || 0;
  const wafCdnSummary = [webAssessment?.web_surface?.waf, webAssessment?.web_surface?.cdn].filter(Boolean).join(" / ") || "-";
  const hasAnyWebSurface = Boolean(
    webAssessment?.web_surface?.technologies?.length ||
      webAssessment?.web_surface?.urls?.length ||
      webAssessment?.web_surface?.login_interfaces?.length ||
      webAssessment?.web_surface?.admin_interfaces?.length ||
      webAssessment?.web_surface?.api_endpoints?.length ||
      findingCount,
  );
  const assessedAssetIds = new Set(webAssessment?.asset_ids || []);
  const selectedWebSurfaceReady = Boolean(
    selectedAssets.length &&
      selectedAssets.every(
        (asset) => ["ip", "service"].includes(asset.asset_type) || assessedAssetIds.has(asset.asset_id),
      ),
  );
  const stageSteps = [
    { label: L("资产发现", "Asset discovery"), done: assets.length > 0, active: !assets.length },
    { label: L("Scope 审批", "Scope approval"), done: approvedCount > 0, active: assets.length > 0 && !approvedCount },
    { label: L("Web 攻击面", "Web surface"), done: hasAnyWebSurface || directHostSelection, active: approvedCount > 0 && !hasAnyWebSurface },
    { label: L("Host 交接", "Host handoff"), done: selectedHostRuns.length > 0, active: selectedWebSurfaceReady && !selectedHostRuns.length },
  ];
  const recommendedStageAction = stageRecommendedAction({
    assets,
    selectedAssetIds,
    selectedApprovedCount,
    hasWebSurface: selectedWebSurfaceReady,
    hostRuns: selectedHostRuns,
  });

  return (
    <>
      <WorkspaceOverview
        eyebrow={L("阶段一 / ASM", "Stage 1 / ASM")}
        title={L("资产与 Web 攻击面", "Assets & Web attack surface")}
        description={L(
          "按任务查看 Stage 1 资产、关系、归属判断、Web/API surface 和候选漏洞；选中资产后可进入 Host 深测。",
          "Inspect Stage 1 assets, relations, ownership, Web/API surface and findings. Select assets to continue into Host pentest.",
        )}
        metrics={[
          { label: L("资产", "Assets"), value: String(assets.length) },
          { label: L("候选", "Candidates"), value: String(candidateCount) },
          { label: L("已批准", "Approved"), value: String(approvedCount) },
          { label: L("Web 候选", "Web findings"), value: String(findingCount) },
        ]}
        actions={<Button onClick={onRefresh}>{t("common.refresh")}</Button>}
      />

      {notice ? <div className="panel span-12 operation-feedback-banner" role="status">{notice}</div> : null}

      <Panel title={L("Stage 1 流程", "Stage 1 flow")} eyebrow="Web Asset Agent" span="span-12">
        <div className="stage-step-strip">
          {stageSteps.map((step, index) => (
            <div className={`stage-step ${step.done ? "done" : ""} ${step.active ? "active" : ""}`} key={step.label}>
              <span>{step.done ? "✓" : index + 1}</span>
              <strong>{step.label}</strong>
            </div>
          ))}
        </div>
      </Panel>

      <Panel title={L("资产图", "Asset graph")} eyebrow={L("关系与归属", "Relations & ownership")} span="span-7">
        <AssetGraphViz graph={assetGraph} selectedAssetIds={selectedAssetIds} onToggleAsset={toggleAsset} />
      </Panel>

      <Panel title={L("Stage 1 操作", "Stage 1 operations")} eyebrow="Web Asset Agent" span="span-5">
        <div className="soft-result-card stage-action-card">
          <strong>{stageActionTitle({ assets, selectedAssetIds, selectedApprovedCount, hasWebSurface: selectedWebSurfaceReady, hostRuns: selectedHostRuns }, L)}</strong>
          <span>
            {L("已选", "Selected")}: {selectedAssetIds.length} / {L("已批准", "approved")}: {selectedApprovedCount}
          </span>
          <span>{stageActionHint({ assets, selectedAssetIds, selectedApprovedCount, hasWebSurface: selectedWebSurfaceReady, findingCount, hostRuns: selectedHostRuns }, L)}</span>
        </div>
        <div className="stage-primary-action">
          {recommendedStageAction === "passive" ? (
            <Button type="primary" block onClick={() => runAction(runPassiveDiscovery, L("被动发现失败", "Passive discovery failed"))}>{L("开始被动发现", "Start passive discovery")}</Button>
          ) : recommendedStageAction === "select" ? (
            <span className="muted">{L("请先在资产图或资产列表中选择目标。", "Select targets in the graph or asset list first.")}</span>
          ) : recommendedStageAction === "approve" ? (
            <Button
              type="primary"
              block
              onClick={() =>
                runAction(async () => {
                  await approveSelectedAssets();
                  if (!directHostSelection) await runWebSurfaceProbe();
                }, L("批准并继续失败", "Approve and continue failed"))
              }
            >
              {directHostSelection ? L("批准目标", "Approve targets") : L("批准并继续 Web 探测", "Approve and continue Web probe")}
            </Button>
          ) : recommendedStageAction === "probe" ? (
            <Button type="primary" block onClick={() => runAction(runWebSurfaceProbe, L("Web 探测失败", "Web surface probe failed"))}>{L("探测 Web 攻击面", "Probe Web surface")}</Button>
          ) : recommendedStageAction === "prepare" ? (
            <Button type="primary" block onClick={() => runAction(prepareHostRuns, L("创建 Host 深测失败", "Create Host pentest failed"))}>{L("创建 Host 深测", "Create Host pentest")}</Button>
          ) : (
            <Button type="primary" block onClick={onOpenHost}>{L("进入 Host 深测", "Open Host pentest")}</Button>
          )}
        </div>
        <AdvancedSection title={L("其它 Stage 1 操作", "Other Stage 1 actions")} className="compact-advanced">
          <Space wrap>
            <Button onClick={() => runAction(runPassiveDiscovery, L("被动发现失败", "Passive discovery failed"))}>{L("重新运行资产发现", "Run discovery again")}</Button>
            <Button disabled={!selectedAssetIds.length} onClick={() => runAction(rejectSelectedAssets, L("拒绝资产失败", "Reject assets failed"))}>{L("拒绝选中资产", "Reject selected")}</Button>
            <Button disabled={!selectedAllApproved} onClick={() => runAction(runWebSurfaceProbe, L("Web 探测失败", "Web surface probe failed"))}>{L("重新运行 Web 探测", "Run Web probe again")}</Button>
          </Space>
        </AdvancedSection>
        <AdvancedSection title={L("手动添加候选资产", "Add candidate manually")} className="">
          <Form layout="vertical" component="div" className="settings-antd-form">
            <div className="form-grid two-col antd-form-grid">
              <Form.Item label={L("类型", "Type")}>
                <Input value={assetForm.assetType} onChange={(event) => setAssetForm({ ...assetForm, assetType: event.target.value })} />
              </Form.Item>
              <Form.Item label={L("值", "Value")}>
                <Input value={assetForm.value} onChange={(event) => setAssetForm({ ...assetForm, value: event.target.value })} />
              </Form.Item>
              <Form.Item className="span-field" label={L("风险标记", "Risk flag")}>
                <Input value={assetForm.riskFlag} onChange={(event) => setAssetForm({ ...assetForm, riskFlag: event.target.value })} />
              </Form.Item>
            </div>
            <Button type="primary" onClick={() => runAction(ingestCandidateAsset, L("添加资产失败", "Ingest asset failed"))}>{L("添加候选", "Add candidate")}</Button>
          </Form>
        </AdvancedSection>
      </Panel>

      <Panel title={L("资产列表", "Assets")} eyebrow="Inventory" span="span-12">
        <div className="table-shell product-table-shell">
          <table>
            <thead>
              <tr>
                <th>{L("选择", "Select")}</th>
                <th>{L("资产", "Asset")}</th>
                <th>{L("类型", "Type")}</th>
                <th>{L("状态", "Status")}</th>
                <th>{L("来源", "Sources")}</th>
                <th>{L("归属", "Ownership")}</th>
                <th>{L("风险", "Risk")}</th>
              </tr>
            </thead>
            <tbody>
              {assets.map((asset) => (
                <tr key={asset.asset_id}>
                  <td>
                    <Checkbox
                      aria-label={L(`选择 ${asset.value}`, `Select ${asset.value}`)}
                      checked={selectedAssetIds.includes(asset.asset_id)}
                      onChange={() => toggleAsset(asset.asset_id)}
                    />
                  </td>
                  <td>
                    <strong>{compact(asset.value, 72)}</strong>
                  </td>
                  <td>{assetTypeLabel(asset.asset_type, L)}</td>
                  <td>
                    <Badge tone={asset.status === "approved" ? "ok" : asset.status === "rejected" ? "danger" : "warn"}>{assetStatusLabel(asset.status, L)}</Badge>
                  </td>
                  <td>{assetSourceSummary(asset, L)}</td>
                  <td>{ownershipLabel(asset.ownership_confidence, L)}</td>
                  <td>{asset.risk_flags?.slice(0, 3).map((flag) => riskFlagLabel(flag, L)).join(" / ") || "-"}</td>
                </tr>
              ))}
              {!assets.length ? (
                <tr>
                  <td colSpan={7}>{L("暂无资产。先从对话入口创建任务或运行被动发现。", "No assets yet. Start from the cockpit or run passive discovery.")}</td>
                </tr>
              ) : null}
            </tbody>
          </table>
        </div>
      </Panel>

      <Panel title={L("Web 评估结果", "Web assessment results")} eyebrow="Surface" span="span-12">
        <div className="product-card-grid three">
          <section className="product-feature-card">
            <strong>{L("技术栈", "Technologies")}</strong>
            <p>{webAssessment?.web_surface?.technologies?.join(" / ") || "-"}</p>
          </section>
          <section className="product-feature-card">
            <strong>WAF/CDN</strong>
            <p>{wafCdnSummary}</p>
          </section>
          <section className="product-feature-card">
            <strong>{L("候选漏洞", "Candidate findings")}</strong>
            <p>{findingCount}</p>
          </section>
        </div>
        {webAssessment?.candidate_findings?.length ? (
          <div className="card-list">
            {webAssessment.candidate_findings.slice(0, 6).map((finding) => (
              <div className="decision-card" key={finding.finding_id}>
                <strong>{finding.title}</strong>
                <p>{compact(`${findingCategoryLabel(finding.category, L)} · ${riskFlagLabel(finding.severity_signal, L)} · ${finding.stage_cap}`, 160)}</p>
                <small>
                  {L("证据引用", "Evidence refs")} {finding.evidence_refs?.length || 0}
                </small>
              </div>
            ))}
          </div>
        ) : (
          <Empty>{L("暂无 Web 候选结果。", "No Web assessment candidates yet.")}</Empty>
        )}
      </Panel>
    </>
  );
}

function stageActionTitle(
  state: {
    assets: Asset[];
    selectedAssetIds: string[];
    selectedApprovedCount: number;
    hasWebSurface: boolean;
    hostRuns: HostRunRecord[];
  },
  L: (zh: string, en: string) => string,
): string {
  if (!state.assets.length) return L("先发现或添加候选资产", "Discover or add candidate assets first");
  if (!state.selectedAssetIds.length) return L("选择要处理的资产", "Select assets to work on");
  if (state.selectedApprovedCount < state.selectedAssetIds.length) return L("审批选中资产", "Approve selected assets");
  if (!state.hasWebSurface) return L("继续 Web/API 攻击面探测", "Continue Web/API surface probing");
  if (!state.hostRuns.length) return L("准备交接给 Host Agent", "Prepare Host Agent handoff");
  return L("已进入 Host 深测阶段", "Host stage is ready");
}

type StageRecommendedAction = "passive" | "select" | "approve" | "probe" | "prepare" | "host";

function stageRecommendedAction(state: {
  assets: Asset[];
  selectedAssetIds: string[];
  selectedApprovedCount: number;
  hasWebSurface: boolean;
  hostRuns: HostRunRecord[];
}): StageRecommendedAction {
  if (!state.assets.length) return "passive";
  if (!state.selectedAssetIds.length) return "select";
  if (state.selectedApprovedCount < state.selectedAssetIds.length) return "approve";
  if (!state.hasWebSurface) return "probe";
  if (!state.hostRuns.length) return "prepare";
  return "host";
}

function stageActionHint(
  state: {
    assets: Asset[];
    selectedAssetIds: string[];
    selectedApprovedCount: number;
    hasWebSurface: boolean;
    findingCount: number;
    hostRuns: HostRunRecord[];
  },
  L: (zh: string, en: string) => string,
): string {
  if (!state.assets.length) {
    return L("运行被动发现，或手动添加一个候选域名、URL、IP、CIDR、ASN。", "Run passive discovery or manually add a candidate domain, URL, IP, CIDR or ASN.");
  }
  if (!state.selectedAssetIds.length) {
    return L("从资产图或资产表中选择一个或多个候选，再进行审批或 Web 探测。", "Select one or more candidates from the graph/table, then approve or probe them.");
  }
  if (state.selectedApprovedCount < state.selectedAssetIds.length) {
    return L("未批准资产不会进入主动探测和 Host 深测；请先批准或拒绝选中资产。", "Unapproved assets will not enter active probing or Host testing; approve or reject selected assets first.");
  }
  if (!state.hasWebSurface) {
    return L("已批准资产后，可以执行非破坏性 Web 探测，产出技术栈、入口、API 线索和候选漏洞。", "After approval, run non-destructive Web probing to collect tech stack, entry points, API hints and candidate findings.");
  }
  if (!state.findingCount) {
    return L("当前已有 Web surface，可以选择目标并创建 Host 深测。", "Web surface is ready; select targets and create Host pentest runs.");
  }
  if (!state.hostRuns.length) {
    return L("创建 Host 深测后，系统会自动生成并校验 Handoff，然后进入独立 Host run。", "Create Host pentest runs; the system validates the handoff automatically.");
  }
  return L("Host run 已创建，可以从 Host 深测页继续 Stage 2。", "Host run is created; continue Stage 2 from the Host page.");
}

function assetSourceSummary(asset: Asset, L: (zh: string, en: string) => string): string {
  const sources = asset.sources || [];
  if (!sources.length) return "-";
  const named = sources.slice(0, 2).map((source) => sourceTypeLabel(source.source_type || source.source_id, L)).filter(Boolean);
  const suffix = sources.length > named.length ? L(` 等 ${sources.length} 个来源`, ` + ${sources.length - named.length} more`) : "";
  return `${named.join(" / ")}${suffix}`;
}

function assetTypeLabel(value: string, L: (zh: string, en: string) => string): string {
  const normalized = value.toLowerCase();
  const labels: Record<string, [string, string]> = {
    domain: ["域名", "domain"],
    root_domain: ["根域名", "root domain"],
    subdomain: ["子域名", "subdomain"],
    host: ["主机", "host"],
    ip: ["IP", "IP"],
    cidr: ["CIDR", "CIDR"],
    asn: ["ASN", "ASN"],
    url: ["URL", "URL"],
    service: ["服务", "service"],
  };
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : value.replace(/_/g, " ");
}

function sourceTypeLabel(value: string | undefined, L: (zh: string, en: string) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, [string, string]> = {
    operator_natural_language: ["自然语言输入", "operator input"],
    passive: ["被动发现", "passive"],
    certificate_transparency: ["证书透明度", "certificate transparency"],
    dns: ["DNS", "DNS"],
    whois: ["WHOIS", "WHOIS"],
    manual: ["手动添加", "manual"],
    web_probe: ["Web 探测", "Web probe"],
    nuclei: ["Nuclei 安全模板", "Nuclei safe template"],
  };
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : value || "-";
}

function assetStatusLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, [string, string]> = {
    candidate: ["待审批", "Pending review"],
    approved: ["已批准", "Approved"],
    rejected: ["已拒绝", "Rejected"],
    active: ["可测试", "Ready"],
    stage2_ready: ["可交接 Host", "Host-ready"],
  };
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : String(value || "-").replace(/_/g, " ");
}

function ownershipLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, [string, string]> = {
    confirmed: ["已确认", "confirmed"],
    likely_owned: ["大概率归属", "likely owned"],
    candidate: ["待判断", "candidate"],
    shared: ["共享资产", "shared"],
    third_party: ["第三方", "third party"],
    unknown: ["未知", "unknown"],
  };
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : value || "-";
}

function riskFlagLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, [string, string]> = {
    low: ["低", "low"],
    medium: ["中", "medium"],
    high: ["高", "high"],
    critical: ["严重", "critical"],
    exposed_admin: ["管理入口", "exposed admin"],
    exposed_api: ["API 暴露", "exposed API"],
    waf: ["WAF", "WAF"],
    cdn: ["CDN", "CDN"],
    shared_ip: ["共享 IP", "shared IP"],
    third_party: ["第三方", "third party"],
  };
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : value || "-";
}

function findingCategoryLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, [string, string]> = {
    exposure: ["暴露面", "exposure"],
    misconfiguration: ["弱配置", "misconfiguration"],
    auth: ["认证与登录", "authentication"],
    api: ["API 风险", "API risk"],
    cve_signal: ["CVE 信号", "CVE signal"],
    sensitive_file: ["敏感文件", "sensitive file"],
  };
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : value || "-";
}
