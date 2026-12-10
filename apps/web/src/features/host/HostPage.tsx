import { FileTextOutlined, PlusOutlined, ReloadOutlined } from "@ant-design/icons";
import { Alert, Button, Space, Tag } from "antd";

import { ObligationBoard } from "../../components/obligation-board";
import { HostRunEvidencePanel } from "../../components/host-run-evidence";
import { HostRunRecoveryPanel } from "../../components/host-run-recovery";
import { RuntimeV3RunPanel } from "../../components/runtime-v3-run-panel";
import { TaskScopeSwitcher } from "../../components/task-scope-switcher";
import { WorkspaceOverview } from "../../components/product-workspace";
import { Panel } from "../../components/ui";
import { classLabel } from "../../product/run-vocabulary";
import type { ComponentProps } from "react";

type RunRecoveryPanelProps = ComponentProps<typeof HostRunRecoveryPanel>;
type HostRunEvidencePanelProps = ComponentProps<typeof HostRunEvidencePanel>;

export function HostPage({
  L,
  t,
  hostRunCount,
  evidenceCount,
  evidenceSyncCount,
  hostModelReady,
  canCreateFromAssets,
  onCreateFromAssets,
  onOpenCockpit,
  onOpenSettings,
  onOpenReports,
  onRefresh,
  hostEvidenceProps,
  runRecoveryProps,
  selectedMissionId,
  onSelectMission,
  onSelectEngagement,
  engagementId,
  runtimeV3RunId,
  coverageGaps,
  domainLedger,
  coverageDebt,
  coverageStateAvailable,
}: {
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
  t: (key: string) => string;
  hostRunCount: number;
  evidenceCount: number;
  evidenceSyncCount: number;
  hostModelReady: boolean;
  canCreateFromAssets: boolean;
  onCreateFromAssets: () => void;
  onOpenCockpit: () => void;
  onOpenSettings: () => void;
  onOpenReports: () => void;
  onRefresh: () => void;
  hostEvidenceProps: HostRunEvidencePanelProps;
  runRecoveryProps: RunRecoveryPanelProps;
  selectedMissionId: string;
  onSelectMission: (mission: { mission_id: string; mission_type: string; title: string; engagement_id?: string; primary_conversation_id?: string }) => void;
  onSelectEngagement: (engagementId: string) => void;
  engagementId: string;
  runtimeV3RunId?: string;
  coverageGaps: Record<string, unknown>;
  domainLedger?: {
    surface_fact_count?: number;
    mechanism_hypothesis_count?: number;
    proof_attempt_count?: number;
    evidence_count?: number;
    finding_count?: number;
    coverage_debt_count?: number;
    input_point_count?: number;
    endpoint_discovered_count?: number;
    endpoint_visited_count?: number;
    mechanism_debt_count?: number;
    evidence_triage_debt_count?: number;
    surface_review_debt_count?: number;
    endpoint_visit_debt_count?: number;
    proof_debt_count?: number;
    mutation_debt_count?: number;
    finding_contract_debt_count?: number;
    target_unreachable_debt_count?: number;
  };
  coverageDebt: Array<{ debt_id: string; kind: string; target: string; class: string; reason: string }>;
  coverageStateAvailable: boolean;
}) {
  const count = (key: string) => {
    const value = Number(coverageGaps[key] || 0);
    return Number.isFinite(value) ? value : 0;
  };
  const unresolvedMechanisms = Array.isArray(coverageGaps.unresolved_coverage_requirements)
    ? coverageGaps.unresolved_coverage_requirements as Record<string, unknown>[]
    : [];
  const openMechanismCount = count("unresolved_coverage_requirement_count") || unresolvedMechanisms.length;
  const blockedSurfaces = count("unresolved_surface_review_count");
  const candidates = count("uncovered_candidate_input_count");
  const openWrites = count("unresolved_durable_mutation_count");
  const proofStateAvailable = coverageStateAvailable && (
    Boolean(domainLedger) || Object.keys(coverageGaps).length > 0
  );
  const canonicalCount = (key: keyof NonNullable<typeof domainLedger>) => {
    const value = domainLedger?.[key];
    return typeof value === "number" ? value : undefined;
  };
  const visitedEndpoints = canonicalCount("endpoint_visited_count") ?? count("visited_endpoint_count");
  const discoveredEndpoints = canonicalCount("endpoint_discovered_count") ?? count("discovered_endpoint_count");
  const inputPoints = canonicalCount("input_point_count") ?? count("input_point_count");
  const mechanismDebt = canonicalCount("mechanism_debt_count") ?? openMechanismCount;
  const evidenceTriageDebt = canonicalCount("evidence_triage_debt_count") ?? count("evidence_triage_debt_count");
  const surfaceDebt = canonicalCount("surface_review_debt_count") ?? blockedSurfaces;
  const mutationDebt = canonicalCount("mutation_debt_count") ?? openWrites;
  const findingContractDebt = canonicalCount("finding_contract_debt_count") ?? 0;
  const endpointDebt = canonicalCount("endpoint_visit_debt_count") ?? Math.max(0, discoveredEndpoints - visitedEndpoints);
  const proofDebt = canonicalCount("proof_debt_count") ?? 0;
  const targetUnreachableDebt = canonicalCount("target_unreachable_debt_count") ?? 0;
  const proofNotStarted = hostRunCount === 0;
  const proofIncomplete = proofStateAvailable && Boolean(
    mechanismDebt || evidenceTriageDebt || surfaceDebt || endpointDebt || proofDebt || candidates || mutationDebt || findingContractDebt || targetUnreachableDebt,
  );
  const display = (value: number | undefined) => proofStateAvailable && value !== undefined ? String(value) : "—";
  return (
    <>
      <TaskScopeSwitcher
        selectedMissionId={selectedMissionId}
        selectedEngagementId={engagementId}
        onSelectMission={onSelectMission}
        missionTypes={["host_pentest"]}
        onSelectEngagement={onSelectEngagement}
      />
      {/* The four numbers below are read from the mission selected above, not from the whole
          project: with a Recon mission selected the row read "Host 运行 0" beside a project that
          has host runs (seen in a real browser, 2026-09-20).  The number is right; the scope has
          to be said out loud, so a reader does not take it for a project total. */}
      <WorkspaceOverview
        eyebrow={L("generated.stage2.59053351")}
        title={L("generated.hostPentestAndProofLoop")}
        description={L("generated.manageHostRunsCreatedFromApprovedAssetsIncludingLanggraphProofLoopEvidence")}
        metrics={[
          { label: L("generated.hostRuns.78b20f45"), value: String(hostRunCount) },
          { label: L("ui.projectEvidence"), value: String(evidenceCount) },
          { label: L("generated.evidencePackages"), value: String(evidenceSyncCount) },
          { label: L("generated.model"), value: hostModelReady ? L("generated.ready.557e044f") : L("generated.missing.6ff3317a") },
        ]}
        children={<p className="muted overview-metric-scope">{L("generated.metricsAreForTheSelectedMission")}</p>}
        actions={
          <Space wrap>
            <Button icon={<PlusOutlined />} disabled={!canCreateFromAssets} onClick={onCreateFromAssets}>
              {L("generated.createFromSelectedAssets")}
            </Button>
            {evidenceCount > 0 ? (
              <Button type="primary" icon={<FileTextOutlined />} onClick={onOpenReports}>
                {L("generated.viewReport")}
              </Button>
            ) : null}
            <Button icon={<ReloadOutlined />} onClick={onRefresh}>{t("common.refresh")}</Button>
          </Space>
        }
      />
      {/* The page reads in the order an operator asks the questions:
          1) what is this run checking (below), 2) what is happening right now and what
          does it need from me, 3) what has it concluded, 4) what produced those
          conclusions, 5) can it be resumed.  The obligation list is the new part -- it is
          what the run works on now; the console and the recovery panel were rebuilt from
          the pre-rework presentation because their readings are unchanged and that
          standard (progressive disclosure, ids behind tooltips, sentences for empty
          states) is the one this page has to meet. */}
      {runtimeV3RunId ? (
        <RuntimeV3RunPanel runId={runtimeV3RunId} />
      ) : (
        <>
      <ObligationBoard
        engagementId={engagementId}
        missionId={selectedMissionId}
        live={["prepared", "running"].includes(String(runRecoveryProps.selectedHostRun?.status || ""))}
        onOpenCockpit={onOpenCockpit}
      />
      <Panel
        title={L("hostCoverage.title")}
        eyebrow={L("hostCoverage.eyebrow")}
        span="span-12"
        id="host-proof-coverage"
      >
        <p className="muted">{L("hostCoverage.hint")}</p>
        <div className="host-evidence-summary">
          <span>{L("hostCoverage.visited")} <strong>{display(visitedEndpoints)}/{display(discoveredEndpoints)}</strong></span>
          <span>{L("hostCoverage.inputs")} <strong>{display(inputPoints)}</strong></span>
          <span>{L("hostCoverage.mechanisms")} <strong>{display(mechanismDebt)}</strong></span>
          <span>{L("hostCoverage.evidenceTriage")} <strong>{display(evidenceTriageDebt)}</strong></span>
          <span>{L("hostCoverage.unvisited")} <strong>{display(endpointDebt)}</strong></span>
          <span>{L("hostCoverage.proofDebt")} <strong>{display(proofDebt)}</strong></span>
          <span>{L("hostCoverage.blocked")} <strong>{display(surfaceDebt)}</strong></span>
          <span>{L("hostCoverage.candidates")} <strong>{display(candidates)}</strong></span>
          <span>{L("hostCoverage.mutations")} <strong>{display(mutationDebt)}</strong></span>
        </div>
        {domainLedger ? (
          <div className="host-evidence-summary" aria-label="canonical-domain-ledger">
            <span>{L("hostCoverage.surfaceFacts")} <strong>{domainLedger.surface_fact_count || 0}</strong></span>
            <span>{L("hostCoverage.hypotheses")} <strong>{domainLedger.mechanism_hypothesis_count || 0}</strong></span>
            <span>{L("hostCoverage.proofAttempts")} <strong>{domainLedger.proof_attempt_count || 0}</strong></span>
            <span>{L("hostCoverage.canonicalEvidence")} <strong>{domainLedger.evidence_count || 0}</strong></span>
            <span>{L("hostCoverage.findings")} <strong>{domainLedger.finding_count || 0}</strong></span>
            <span>{L("hostCoverage.coverageDebt")} <strong>{domainLedger.coverage_debt_count ?? coverageDebt.length}</strong></span>
          </div>
        ) : null}
        <Alert
          showIcon
          type={proofNotStarted || !proofStateAvailable ? "info" : proofIncomplete ? "warning" : "success"}
          message={L(
            proofNotStarted
              ? "hostCoverage.notStarted"
              : !proofStateAvailable
                ? "hostCoverage.unavailable"
                : proofIncomplete
                  ? "hostCoverage.open"
                  : "hostCoverage.clean",
          )}
          description={L(
            proofNotStarted
              ? "hostCoverage.notStartedDetail"
              : !proofStateAvailable
                ? "hostCoverage.unavailableDetail"
                : proofIncomplete
                  ? "hostCoverage.openDetail"
                  : "hostCoverage.cleanDetail",
            {
              value1: mechanismDebt,
              value2: surfaceDebt,
              value3: evidenceTriageDebt + candidates + mutationDebt + findingContractDebt + endpointDebt + proofDebt + targetUnreachableDebt,
            },
          )}
        />
        {unresolvedMechanisms.length ? (
          <Space wrap style={{ marginTop: 12 }}>
            {unresolvedMechanisms.slice(0, 10).map((row, index) => {
              const unit = (row.unit && typeof row.unit === "object" ? row.unit : row) as Record<string, unknown>;
              return (
                <Tag key={`${String(row.class || "mechanism")}-${String(unit.endpoint || "")}-${index}`}>
                  {classLabel(L, String(row.class || ""))} · {String(unit.method || "")} {String(unit.endpoint || "")} {String(unit.name || "")}
                </Tag>
              );
            })}
          </Space>
        ) : null}
      </Panel>
      <HostRunEvidencePanel {...hostEvidenceProps} />
      <HostRunRecoveryPanel {...runRecoveryProps} />
        </>
      )}
    </>
  );
}
