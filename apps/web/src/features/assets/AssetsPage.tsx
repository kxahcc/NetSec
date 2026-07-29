import type { Dispatch, SetStateAction } from "react";
import { Alert, Button, Checkbox, Form, Input, Space } from "antd";
import { CheckOutlined } from "@ant-design/icons";
import { AdvancedSection, WorkspaceOverview } from "../../components/product-workspace";
import { Badge, Empty, Panel } from "../../components/ui";
import type { Asset, AssetGraphResponse, FlowStateResponse, HostRunRecord, WebAssessmentResponse, WebSurfaceProbeResponse } from "../../types";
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
  flowState,
  lastWebProbe,
  hostRuns,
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
  prepareHostRuns,
  ingestCandidateAsset,
}: {
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
  t: (key: string) => string;
  assets: Asset[];
  assetGraph: AssetGraphResponse | null;
  selectedAssetIds: string[];
  webAssessment: WebAssessmentResponse | null;
  flowState: FlowStateResponse | null;
  lastWebProbe: WebSurfaceProbeResponse | null;
  hostRuns: HostRunRecord[];
  notice: string;
  assetForm: AssetFormState;
  setAssetForm: Dispatch<SetStateAction<AssetFormState>>;
  onRefresh: () => void;
  onOpenHost: () => void;
  runAction: RunAction;
  toggleAsset: (assetId: string) => void;
  runPassiveDiscovery: () => Promise<unknown> | unknown;
  approveSelectedAssets: () => Promise<boolean>;
  rejectSelectedAssets: () => Promise<unknown> | unknown;
  runWebSurfaceProbe: () => Promise<unknown> | unknown;
  prepareHostRuns: (assetIds?: string[]) => Promise<unknown> | unknown;
  ingestCandidateAsset: () => Promise<unknown> | unknown;
}) {
  const candidateCount = assets.filter((asset) => asset.status === "candidate").length;
  const approvedCount = assets.filter((asset) => asset.status === "approved" || Boolean(asset.approved_at)).length;
  const selectedAssets = assets.filter((asset) => selectedAssetIds.includes(asset.asset_id));
  const selectedApprovedCount = selectedAssets.filter((asset) => asset.status === "approved" || Boolean(asset.approved_at)).length;
  const selectedAllApproved = Boolean(selectedAssetIds.length && selectedApprovedCount === selectedAssetIds.length);
  const selectedHostRuns = hostRuns.filter((run) => selectedAssetIds.includes(run.handoff.target.asset_id));
  const findingCount = webAssessment?.candidate_findings?.length || 0;
  const latestProbeFailureCount = lastWebProbe?.run.command_failures.length || 0;
  const latestProbeCommandCount = lastWebProbe?.run.command_results.length || 0;
  const latestProbeFailedTools = Array.from(
    new Set((lastWebProbe?.run.command_failures || []).map((failure) => failure.tool_name).filter(Boolean)),
  );
  const latestProbeAllFailed = Boolean(
    latestProbeCommandCount && latestProbeFailureCount >= latestProbeCommandCount,
  );
  const wafCdnSummary = [webAssessment?.web_surface?.waf, webAssessment?.web_surface?.cdn].filter(Boolean).join(" / ") || "-";
  const handoffReadyAssetIds = new Set(flowState?.handoff_ready_asset_ids || []);
  const selectedHandoffReadyAssetIds = selectedAssetIds.filter((assetId) => handoffReadyAssetIds.has(assetId));
  const hostRunAssetIds = new Set(selectedHostRuns.map((run) => run.handoff.target.asset_id));
  const handoffTargetsWithoutRun = selectedHandoffReadyAssetIds.filter((assetId) => !hostRunAssetIds.has(assetId));
  const flowStepsById = new Map((flowState?.steps || []).map((step) => [step.step_id, step]));
  const stageSteps = [
    { id: "asset_discovery", label: L("generated.assetDiscovery") },
    { id: "scope_confirmation", label: L("generated.scopeApproval") },
    { id: "web_surface", label: L("generated.webSurface") },
    { id: "stage2_handoff", label: L("generated.hostHandoff") },
  ].map(({ id, label }) => {
    const status = flowStepsById.get(id)?.status || "pending";
    return { label, done: status === "done", active: ["active", "ready"].includes(status) };
  });
  const recommendedStageAction = stageRecommendedAction({
    assets,
    selectedAssetIds,
    selectedApprovedCount,
    handoffReadyAssetCount: selectedHandoffReadyAssetIds.length,
    handoffTargetsWithoutRunCount: handoffTargetsWithoutRun.length,
  });

  return (
    <>
      <WorkspaceOverview
        eyebrow={L("generated.stage1Asm")}
        title={L("generated.assetsWebAttackSurface")}
        description={L("generated.inspectStage1AssetsRelationsOwnershipWebApiSurfaceAndFindingsSelect")}
        metrics={[
          { label: L("generated.assets"), value: String(assets.length) },
          { label: L("generated.candidates"), value: String(candidateCount) },
          { label: L("generated.approved.21391060"), value: String(approvedCount) },
          { label: L("generated.webFindings"), value: String(findingCount) },
        ]}
        actions={<Button onClick={onRefresh}>{t("common.refresh")}</Button>}
      />

      {notice ? <div className="panel span-12 operation-feedback-banner" role="status">{notice}</div> : null}

      {latestProbeFailureCount ? (
        <Alert
          className="span-12"
          showIcon
          type={latestProbeAllFailed ? "error" : "warning"}
          title={
            latestProbeAllFailed
              ? L("generated.webSurfaceProbeProducedNoValidObservation")
              : L("generated.webSurfaceProbeCompletedWithReducedCoverage")
          }
          description={L("generated.webSurfaceProbeFailureSummary", {
            value1: latestProbeCommandCount - latestProbeFailureCount,
            value2: latestProbeFailureCount,
            value3: latestProbeFailedTools.join(", ") || "-",
          })}
        />
      ) : null}

      <Panel title={L("generated.stage1Flow")} eyebrow="Web Asset Agent" span="span-12">
        <div className="stage-step-strip">
          {stageSteps.map((step, index) => (
            <div className={`stage-step ${step.done ? "done" : ""} ${step.active ? "active" : ""}`} key={step.label}>
              <span>{step.done ? <CheckOutlined aria-label={L("generated.completed")} /> : index + 1}</span>
              <strong>{step.label}</strong>
            </div>
          ))}
        </div>
      </Panel>

      <Panel title={L("generated.assetGraph")} eyebrow={L("generated.relationsOwnership")} span="span-7">
        <AssetGraphViz graph={assetGraph} selectedAssetIds={selectedAssetIds} onToggleAsset={toggleAsset} />
      </Panel>

      <Panel title={L("generated.stage1Operations")} eyebrow="Web Asset Agent" span="span-5">
        <div className="soft-result-card stage-action-card">
          <strong>{stageActionTitle({ assets, selectedAssetIds, selectedApprovedCount, handoffReadyAssetCount: selectedHandoffReadyAssetIds.length, hostRuns: selectedHostRuns }, L)}</strong>
          <span>
            {L("generated.selected")}: {selectedAssetIds.length} / {L("generated.approved")}: {selectedApprovedCount}
          </span>
          <span>{L("generated.hostReady")}: {selectedHandoffReadyAssetIds.length}</span>
          <span>{stageActionHint({ assets, selectedAssetIds, selectedApprovedCount, handoffReadyAssetCount: selectedHandoffReadyAssetIds.length, findingCount, hostRuns: selectedHostRuns }, L)}</span>
        </div>
        <div className="stage-primary-action">
          {recommendedStageAction === "passive" ? (
            <Button type="primary" block onClick={() => runAction(runPassiveDiscovery, L("generated.passiveDiscoveryFailed"))}>{L("generated.startPassiveDiscovery")}</Button>
          ) : recommendedStageAction === "select" ? (
            <span className="muted">{L("generated.selectTargetsInTheGraphOrAssetListFirst")}</span>
          ) : recommendedStageAction === "approve" ? (
            <Button
              type="primary"
              block
              onClick={() =>
                runAction(async () => {
                  const approved = await approveSelectedAssets();
                  if (approved) onRefresh();
                }, L("generated.approveAndContinueFailed"))
              }
            >
              {L("generated.approveTargets")}
            </Button>
          ) : recommendedStageAction === "probe" ? (
            <Button type="primary" block onClick={() => runAction(runWebSurfaceProbe, L("generated.webSurfaceProbeFailed"))}>{L("generated.probeWebSurface")}</Button>
          ) : recommendedStageAction === "prepare" ? (
            <Button type="primary" block onClick={() => runAction(() => prepareHostRuns(handoffTargetsWithoutRun), L("generated.createHostPentestFailed"))}>{L("generated.previewHostHandoff")}</Button>
          ) : (
            <Button type="primary" block onClick={onOpenHost}>{L("generated.openHostPentest")}</Button>
          )}
        </div>
        <AdvancedSection title={L("generated.otherStage1Actions")} className="compact-advanced">
          <Space wrap>
            <Button onClick={() => runAction(runPassiveDiscovery, L("generated.passiveDiscoveryFailed"))}>{L("generated.runDiscoveryAgain")}</Button>
            <Button disabled={!selectedAssetIds.length} onClick={() => runAction(rejectSelectedAssets, L("generated.rejectAssetsFailed"))}>{L("generated.rejectSelected")}</Button>
            <Button disabled={!selectedAllApproved} onClick={() => runAction(runWebSurfaceProbe, L("generated.webSurfaceProbeFailed"))}>{L("generated.runWebProbeAgain")}</Button>
          </Space>
        </AdvancedSection>
        <AdvancedSection title={L("generated.addCandidateManually")} className="">
          <Form layout="vertical" component="div" className="settings-antd-form">
            <div className="form-grid two-col antd-form-grid">
              <Form.Item label={L("generated.type.169e5ba6")}>
                <Input value={assetForm.assetType} onChange={(event) => setAssetForm({ ...assetForm, assetType: event.target.value })} />
              </Form.Item>
              <Form.Item label={L("generated.value")}>
                <Input value={assetForm.value} onChange={(event) => setAssetForm({ ...assetForm, value: event.target.value })} />
              </Form.Item>
              <Form.Item className="span-field" label={L("generated.riskFlag")}>
                <Input value={assetForm.riskFlag} onChange={(event) => setAssetForm({ ...assetForm, riskFlag: event.target.value })} />
              </Form.Item>
            </div>
            <Button type="primary" onClick={() => runAction(ingestCandidateAsset, L("generated.ingestAssetFailed"))}>{L("generated.addCandidate")}</Button>
          </Form>
        </AdvancedSection>
      </Panel>

      <Panel title={L("generated.assets.476cac07")} eyebrow="Inventory" span="span-12">
        <div className="table-shell product-table-shell">
          <table>
            <thead>
              <tr>
                <th>{L("generated.select")}</th>
                <th>{L("generated.asset")}</th>
                <th>{L("generated.type.169e5ba6")}</th>
                <th>{L("generated.status")}</th>
                <th>{L("generated.sources")}</th>
                <th>{L("generated.ownership.4a6ed0c0")}</th>
                <th>{L("generated.risk")}</th>
              </tr>
            </thead>
            <tbody>
              {assets.map((asset) => (
                <tr key={asset.asset_id}>
                  <td>
                    <Checkbox
                      aria-label={L("generated.select.8f3afc01", { value1: asset.value })}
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
                  <td colSpan={7}>{L("generated.noAssetsYetStartFromTheCockpitOrRunPassiveDiscovery")}</td>
                </tr>
              ) : null}
            </tbody>
          </table>
        </div>
      </Panel>

      <Panel title={L("generated.webAssessmentResults")} eyebrow="Surface" span="span-12">
        <div className="product-card-grid three">
          <section className="product-feature-card">
            <strong>{L("generated.technologies")}</strong>
            <p>{webAssessment?.web_surface?.technologies?.join(" / ") || "-"}</p>
          </section>
          <section className="product-feature-card">
            <strong>WAF/CDN</strong>
            <p>{wafCdnSummary}</p>
          </section>
          <section className="product-feature-card">
            <strong>{L("generated.candidateFindings")}</strong>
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
                  {L("generated.evidenceRefs.33a4ce15")} {finding.evidence_refs?.length || 0}
                </small>
              </div>
            ))}
          </div>
        ) : (
          <Empty>{L("generated.noWebAssessmentCandidatesYet")}</Empty>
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
    handoffReadyAssetCount: number;
    hostRuns: HostRunRecord[];
  },
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  if (!state.assets.length) return L("generated.discoverOrAddCandidateAssetsFirst");
  if (!state.selectedAssetIds.length) return L("generated.selectAssetsToWorkOn");
  if (state.selectedApprovedCount < state.selectedAssetIds.length) return L("generated.approveSelectedAssets");
  if (!state.handoffReadyAssetCount) return L("generated.continueWebApiSurfaceProbing");
  if (!state.hostRuns.length) return L("generated.prepareHostAgentHandoff");
  return L("generated.hostStageIsReady");
}

type StageRecommendedAction = "passive" | "select" | "approve" | "probe" | "prepare" | "host";

function stageRecommendedAction(state: {
  assets: Asset[];
  selectedAssetIds: string[];
  selectedApprovedCount: number;
  handoffReadyAssetCount: number;
  handoffTargetsWithoutRunCount: number;
}): StageRecommendedAction {
  if (!state.assets.length) return "passive";
  if (!state.selectedAssetIds.length) return "select";
  if (state.selectedApprovedCount < state.selectedAssetIds.length) return "approve";
  if (!state.handoffReadyAssetCount) return "probe";
  if (state.handoffTargetsWithoutRunCount) return "prepare";
  return "host";
}

function stageActionHint(
  state: {
    assets: Asset[];
    selectedAssetIds: string[];
    selectedApprovedCount: number;
    handoffReadyAssetCount: number;
    findingCount: number;
    hostRuns: HostRunRecord[];
  },
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  if (!state.assets.length) {
    return L("generated.runPassiveDiscoveryOrManuallyAddACandidateDomainUrlIpCidr");
  }
  if (!state.selectedAssetIds.length) {
    return L("generated.selectOneOrMoreCandidatesFromTheGraphTableThenApproveOr");
  }
  if (state.selectedApprovedCount < state.selectedAssetIds.length) {
    return L("generated.unapprovedAssetsWillNotEnterActiveProbingOrHostTestingApproveOr");
  }
  if (!state.handoffReadyAssetCount) {
    return L("generated.afterApprovalRunNonDestructiveWebProbingToCollectTechStackEntry");
  }
  if (!state.findingCount) {
    return L("generated.webSurfaceIsReadySelectTargetsAndCreateHostPentestRuns");
  }
  if (!state.hostRuns.length) {
    return L("generated.createHostPentestRunsTheSystemValidatesTheHandoffAutomatically");
  }
  return L("generated.hostRunIsCreatedContinueStage2FromTheHostPage");
}

function assetSourceSummary(asset: Asset, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const sources = asset.sources || [];
  if (!sources.length) return "-";
  const named = sources.slice(0, 2).map((source) => sourceTypeLabel(source.source_type || source.source_id, L)).filter(Boolean);
  const suffix = sources.length > named.length ? L("generated.more", { value1: sources.length, value2: sources.length - named.length }) : "";
  return `${named.join(" / ")}${suffix}`;
}

function assetTypeLabel(value: string, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = value.toLowerCase();
  const labels: Record<string, string> = {
    domain: "generated.domain",
    root_domain: "generated.rootDomain.0b88c8e8",
    subdomain: "generated.subdomain.d4e1878d",
    host: "generated.host.3197f2de",
    ip: "generated.ip",
    cidr: "generated.cidr",
    asn: "generated.asn",
    url: "generated.url",
    service: "generated.service.09ce509d",
  };
  const label = labels[normalized];
  return label ? L(label) : value.replace(/_/g, " ");
}

function sourceTypeLabel(value: string | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, string> = {
    operator_natural_language: "generated.operatorInput",
    passive: "generated.passive",
    certificate_transparency: "generated.certificateTransparency",
    dns: "generated.dns",
    whois: "generated.whois",
    manual: "generated.manual.f3581aa6",
    web_probe: "generated.webProbe",
    nuclei: "generated.nucleiSafeTemplate",
  };
  const label = labels[normalized];
  return label ? L(label) : value || "-";
}

function assetStatusLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, string> = {
    candidate: "generated.pendingReview",
    approved: "generated.approved.21391060",
    rejected: "generated.rejected.0065a32a",
    active: "generated.ready.08a93c45",
    stage2_ready: "generated.hostReady",
  };
  const label = labels[normalized];
  return label ? L(label) : String(value || "-").replace(/_/g, " ");
}

function ownershipLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, string> = {
    confirmed: "generated.confirmed.9317f733",
    likely_owned: "generated.likelyOwned.b350b985",
    candidate: "generated.candidate.e46ebad9",
    shared: "generated.shared.5de3cf59",
    third_party: "generated.thirdParty.26ff7896",
    unknown: "generated.unknown",
  };
  const label = labels[normalized];
  return label ? L(label) : value || "-";
}

function riskFlagLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, string> = {
    low: "generated.low.207281c3",
    medium: "generated.medium.fc985d4f",
    high: "generated.high.528cba09",
    critical: "generated.critical.8efe89e8",
    exposed_admin: "generated.exposedAdmin",
    exposed_api: "generated.exposedApi",
    waf: "generated.waf",
    cdn: "generated.cdn",
    shared_ip: "generated.sharedIp",
    third_party: "generated.thirdParty.26ff7896",
  };
  const label = labels[normalized];
  return label ? L(label) : value || "-";
}

function findingCategoryLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, string> = {
    exposure: "generated.exposure",
    misconfiguration: "generated.misconfiguration",
    auth: "generated.authentication",
    api: "generated.apiRisk",
    cve_signal: "generated.cveSignal",
    sensitive_file: "generated.sensitiveFile",
  };
  const label = labels[normalized];
  return label ? L(label) : value || "-";
}
