import type { Dispatch, SetStateAction } from "react";

import { api } from "../api";
import { csv, summarizeHandoffPackage } from "../app-support";
import type {
  ActionRequest,
  ActionRequestDecision,
  ActionRequestDecisionResponse,
  HandoffPreviewResponse,
  HostRunCancelResponse,
  HostRunRecoveryResponse,
  HostRunRecord,
  HostTargetLoopStateResponse,
  WebSurfaceProbeResponse,
  Asset,
} from "../types";

type Localized = (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
type AssetForm = {
  assetType: string;
  value: string;
  riskFlag: string;
};

type PassiveForm = {
  connectorNames: string;
  dryRun: boolean;
  includeScopeSeeds: boolean;
  ingestCandidates: boolean;
};

type ProbeForm = {
  dryRun: boolean;
  maxAssets: string;
  includeTlsx: boolean;
  includeWafw00f: boolean;
  includeCdncheck: boolean;
  includeKatana: boolean;
  includeNucleiSafe: boolean;
  includeNaabu: boolean;
  includeNmap: boolean;
};

export function useAssetHostActions({
  L,
  currentEngagementId,
  selectedMissionId,
  selectedConversationId,
  assets,
  selectedAssetIds,
  selectedSkillRefs,
  selectedHostRunId,
  actionRequests,
  decideActionRequest,
  assetForm,
  passiveForm,
  probeForm,
  setLastWebProbe,
  setHandoffPreview,
  setSelectedHostRunId,
  setSelectedRuntimeTaskId,
  setHostRuns,
  setHostRunRecovery,
  setHostTargetLoopState,
  setRecoveryNotice,
  refreshEngagement,
  afterMutation,
  notifySuccess,
}: {
  L: Localized;
  currentEngagementId: string;
  selectedMissionId: string;
  selectedConversationId: string;
  assets: Asset[];
  selectedAssetIds: string[];
  selectedSkillRefs: string[];
  selectedHostRunId: string;
  actionRequests: ActionRequest[];
  decideActionRequest: (
    actionRequest: ActionRequest,
    decision: ActionRequestDecision,
    reason?: string,
    resumePayload?: Record<string, unknown>,
  ) => Promise<ActionRequestDecisionResponse>;
  assetForm: AssetForm;
  passiveForm: PassiveForm;
  probeForm: ProbeForm;
  setLastWebProbe: Dispatch<SetStateAction<WebSurfaceProbeResponse | null>>;
  setHandoffPreview: Dispatch<SetStateAction<string>>;
  setSelectedHostRunId: Dispatch<SetStateAction<string>>;
  setSelectedRuntimeTaskId: Dispatch<SetStateAction<string>>;
  setHostRuns: Dispatch<SetStateAction<HostRunRecord[]>>;
  setHostRunRecovery: Dispatch<SetStateAction<HostRunRecoveryResponse | null>>;
  setHostTargetLoopState: Dispatch<SetStateAction<HostTargetLoopStateResponse | null>>;
  setRecoveryNotice: Dispatch<SetStateAction<string>>;
  refreshEngagement: (engagementId?: string, options?: { silent?: boolean }) => Promise<void>;
  afterMutation: (message: string) => Promise<void>;
  notifySuccess: (message: string) => void;
}) {
  function pendingActionRequest(gateType: string) {
    return actionRequests.find(
      (item) => item.gate_type === gateType && ["proposed", "waiting_user", "failed"].includes(item.status),
    );
  }

  async function ingestCandidateAsset() {
    if (!currentEngagementId) throw new Error("Create or select an engagement first.");
    await api.ingestAssets(currentEngagementId, {
      discoveries: [
        {
          asset_type: assetForm.assetType,
          value: assetForm.value,
          source_id: "operator-console-manual",
          source_type: "operator_manual",
          risk_flags: assetForm.riskFlag ? [assetForm.riskFlag] : [],
        },
      ],
    });
    await afterMutation(L("generated.ingestedCandidateAsset", { value1: assetForm.value }));
  }

  async function applyAssetDecision(assetIds: string[], decision: "approve" | "reject") {
    if (!currentEngagementId || !assetIds.length) throw new Error("Select assets first.");
    const actionRequest = pendingActionRequest("asset_approval");
    if (actionRequest) {
      await decideActionRequest(
        actionRequest,
        decision,
        decision === "approve"
          ? "Operator approved the selected assets from the Stage 1 workspace."
          : "Operator rejected the selected assets from the Stage 1 workspace.",
        { asset_ids: assetIds },
      );
      return;
    }
    if (decision === "approve") {
      await api.approveAssets(currentEngagementId, {
        asset_ids: assetIds,
        actor_id: "operator",
        reason: "Operator approved assets from the Stage 1 workspace.",
      });
    } else {
      await api.rejectAssets(currentEngagementId, {
        asset_ids: assetIds,
        actor_id: "operator",
        reason: "Operator rejected assets from the Stage 1 workspace.",
      });
    }
    await refreshEngagement(currentEngagementId, { silent: true });
  }

  async function approveSelectedAssets() {
    await applyAssetDecision(selectedAssetIds, "approve");
    return true;
  }

  async function rejectSelectedAssets() {
    await applyAssetDecision(selectedAssetIds, "reject");
  }

  async function approveAllCandidates(assetIds: string[]) {
    if (!assetIds.length) {
      await afterMutation(L("generated.noCandidateAssetsToApprove"));
      return;
    }
    await applyAssetDecision(assetIds, "approve");
    await afterMutation(L("generated.assetApprovedFromList"));
  }

  async function approveAsset(assetId: string) {
    await applyAssetDecision([assetId], "approve");
    await afterMutation(L("generated.assetApprovedFromList"));
  }

  async function rejectAsset(assetId: string) {
    await applyAssetDecision([assetId], "reject");
    await afterMutation(L("generated.assetRejectedFromList"));
  }

  async function probeAsset(assetId: string) {
    if (!currentEngagementId) throw new Error("Create or select an engagement first.");
    const payload = (await api.probeWebSurface(currentEngagementId, {
      actor_id: "web_asset_agent",
      asset_ids: [assetId],
      profile: {
        dry_run: false,
        max_assets: 1,
        httpx_tech_detect: true,
        include_tlsx: true,
        include_wafw00f: true,
        include_cdncheck: true,
        include_katana: false,
        include_nuclei_safe: false,
        include_naabu: false,
        include_nmap: false,
      },
    })) as WebSurfaceProbeResponse;
    setLastWebProbe(payload);
    await afterMutation(L("generated.webSurfaceProbeCompletedAndTheSurfaceSummaryWasRefreshed"));
    await refreshEngagement(currentEngagementId, { silent: true });
  }

  async function runPassiveDiscovery() {
    if (!currentEngagementId) throw new Error("Create or select an engagement first.");
    const payload = (await api.passiveDiscovery(currentEngagementId, {
      actor_id: "web_asset_agent",
      ingest_candidates: passiveForm.ingestCandidates,
      profile: {
        connector_names: csv(passiveForm.connectorNames),
        dry_run: passiveForm.dryRun,
        include_scope_seeds: passiveForm.includeScopeSeeds,
      },
    })) as { run?: { discoveries?: unknown[]; relations?: unknown[] }; ingestion?: { assets?: unknown[] } | null };
    await afterMutation(
      L("generated.passiveDiscoveryCompletedCandidateSRelationSIngestedAssetS", { value1: payload.run?.discoveries?.length || 0, value2: payload.run?.relations?.length || 0, value3: payload.ingestion?.assets?.length || 0 }),
    );
  }

  async function runWebSurfaceProbe() {
    if (!currentEngagementId || !selectedAssetIds.length) throw new Error("Select approved assets first.");
    const payload = (await api.probeWebSurface(currentEngagementId, {
      actor_id: "web_asset_agent",
      asset_ids: selectedAssetIds,
      profile: {
        dry_run: probeForm.dryRun,
        max_assets: probeForm.maxAssets ? Number(probeForm.maxAssets) : null,
        httpx_tech_detect: true,
        include_tlsx: probeForm.includeTlsx,
        include_wafw00f: probeForm.includeWafw00f,
        include_cdncheck: probeForm.includeCdncheck,
        include_katana: probeForm.includeKatana,
        include_nuclei_safe: probeForm.includeNucleiSafe,
        include_naabu: probeForm.includeNaabu,
        include_nmap: probeForm.includeNmap,
      },
    })) as WebSurfaceProbeResponse;
    setLastWebProbe(payload);
    const commandCount = payload.run.command_results.length;
    const failureCount = payload.run.command_failures.length;
    const failedTools = Array.from(
      new Set(payload.run.command_failures.map((failure) => failure.tool_name).filter(Boolean)),
    );
    if (commandCount > 0 && failureCount >= commandCount) {
      await refreshEngagement(currentEngagementId, { silent: true });
      throw new Error(
        L("generated.webSurfaceProbeAllCommandsFailed", {
          value1: failureCount,
          value2: commandCount,
          value3: failedTools.join(", ") || "-",
        }),
      );
    }
    await afterMutation(
      failureCount
        ? L("generated.webSurfaceProbeDegraded", {
            value1: commandCount - failureCount,
            value2: failureCount,
            value3: failedTools.join(", ") || "-",
          })
        : L("generated.webSurfaceProbeCompletedAndTheSurfaceSummaryWasRefreshed"),
    );
  }

  async function previewHandoff(assetIds: string[] = selectedAssetIds) {
    if (!currentEngagementId || !assetIds.length) throw new Error("Select handoff-ready assets first.");
    const payload = (await api.previewHandoff(currentEngagementId, {
      asset_ids: assetIds,
      actor_id: "operator",
      reason: "Operator requested Host handoff preview from Web UI.",
      skill_refs: selectedSkillRefs,
      max_steps: null,
    })) as HandoffPreviewResponse;
    setHandoffPreview(summarizeHandoffPackage(payload, L));
    await afterMutation(L("generated.handoffPreviewPrepared"));
    notifySuccess(L("generated.handoffPreviewPrepared"));
  }

  async function prepareHostRuns(assetIds: string[] = selectedAssetIds, findingIds: string[] = []) {
    if (!currentEngagementId || !assetIds.length) throw new Error("Select handoff-ready assets first.");
    const selected = assets.filter((asset) => assetIds.includes(asset.asset_id));
    const targets = selected.map((asset) => asset.value).filter(Boolean);
    if (!targets.length) throw new Error("The selected assets have no concrete target values.");
    const primaryTarget = (
      selected.find((asset) => asset.asset_type === "service")
      || selected.find((asset) => asset.asset_type === "ip")
      || selected[0]
    ).value;
    const objective = findingIds.length
      ? `Perform an authorized Host security assessment for the selected findings: ${findingIds.join(", ")}.`
      : "Perform an authorized Host security assessment for the selected authorized targets.";
    const launched = (await api.startRuntimeV3Run({
      engagement_id: currentEngagementId,
      objective,
      target: primaryTarget,
      task_type: "host",
      scope_targets: Array.from(new Set(targets)),
      metadata: { finding_ids: findingIds, selected_asset_ids: assetIds },
    })) as { run_id: string };
    const linked = (await api.createAgentRuntimeTask(currentEngagementId, {
      agent_role: "supervisor",
      status: "running",
      mission_id: selectedMissionId,
      conversation_id: selectedConversationId,
      title: "Runtime V3 Host assessment",
      objective,
      phase: "runtime_v3",
      worker_kind: "supervisor",
      priority: 100,
      actor_id: "operator",
      metadata: {
        execution_owner: "runtime_v3",
        runtime_v3_run_id: launched.run_id,
        runtime_v3_status: "running",
        selected_asset_ids: assetIds,
      },
    })) as { task: { task_id: string } };
    setSelectedRuntimeTaskId(linked.task.task_id);
    setHandoffPreview(L("generated.hostRunsPrepared"));
    await afterMutation(L("generated.hostRunsPrepared"));
    notifySuccess(L("generated.hostRunsPrepared"));
  }

  async function cancelHostRun(runId: string, terminateProcess = true) {
    if (!currentEngagementId) throw new Error("Create or select an engagement first.");
    const payload = (await api.cancelHostRun(currentEngagementId, runId, {
      actor_id: "operator",
      reason: "operator cancelled Host run from Web console",
      terminate_process: terminateProcess,
    })) as HostRunCancelResponse;
    setHostRuns((current) => current.map((run) => (run.run_id === payload.host_run.run_id ? payload.host_run : run)));
    if (selectedHostRunId === payload.host_run.run_id) {
      setHostRunRecovery(null);
      setHostTargetLoopState(null);
      setRecoveryNotice(
        L("generated.cancelledHostRunRefreshRecoveryOnceEvidenceSyncSettles", { value1: payload.host_run.run_id }),
      );
    }
    await afterMutation(L("generated.cancelledHostRun", { value1: runId }));
  }

  return {
    ingestCandidateAsset,
    approveSelectedAssets,
    rejectSelectedAssets,
    approveAllCandidates,
    approveAsset,
    rejectAsset,
    probeAsset,
    runPassiveDiscovery,
    runWebSurfaceProbe,
    previewHandoff,
    prepareHostRuns,
    cancelHostRun,
  };
}
