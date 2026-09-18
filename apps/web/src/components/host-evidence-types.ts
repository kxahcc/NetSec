import type { Dispatch, SetStateAction } from "react";

import type {
  AgentRuntimeTask,
  AgentRuntimeTaskExecutionEnvelopeResponse,
  EvidenceReference,
  HostEvidenceArtifactSummary,
  HostRunEvidenceSyncRecord,
  HostRunEvidenceSyncResponse,
  HostRunRecord,
  HostRunRecoveryResponse,
  HostStageFrameworkStateResponse,
  HostStageMaterializeResponse,
  HostStageRunResponse,
} from "../types";
import type { RunAction } from "../app/useRunAction";

export type ProductActionRunner = RunAction;

export interface HostEvidencePanelProps {
  hostModelReady: boolean;
  /** Persistent Stage-2 run agent task (metadata.host_stage_run_agent). */
  runAgentTask: AgentRuntimeTask | null;
  selectedSkillRefs: string[];
  selectedHostRun: HostRunRecord | null;
  hostRunTargetLabel: (run: HostRunRecord) => string;
  recoveryNotice: string;
  hostStageState: HostStageFrameworkStateResponse | null;
  lastHostStageMaterialize: HostStageMaterializeResponse | null;
  lastRuntimeTaskExecutionEnvelope: AgentRuntimeTaskExecutionEnvelopeResponse | null;
  lastHostStageRun: HostStageRunResponse | null;
  loadRuntimeTaskExecutionEnvelope: (taskId: string) => Promise<unknown>;
  currentEngagementId: string;
  loadHostRunRecovery: (engagementId: string, runId: string) => Promise<unknown>;
  selectedHostActionGateIds: string[];
  pendingRepairCount: number;
  handoffPreview: string;
  hostRuns: HostRunRecord[];
  selectedHostRunId: string;
  setSelectedHostRunId: Dispatch<SetStateAction<string>>;
  cancelHostRun: (runId: string, terminateProcess?: boolean) => Promise<void>;
  TERMINAL_HOST_RUN_STATUSES: ReadonlySet<string>;
  evidenceCounts: Record<string, number>;
  evidenceRefs: EvidenceReference[];
  targetLabel: (binding: Record<string, string | number | null>) => string;
  hostEvidenceSyncs: HostRunEvidenceSyncRecord[];
  selectedHostEvidenceSyncRecord: HostRunEvidenceSyncRecord | null;
  latestHostEvidenceSync: HostRunEvidenceSyncRecord | null;
  selectedHostEvidenceSyncId: string;
  setSelectedHostEvidenceSyncId: Dispatch<SetStateAction<string>>;
  selectedHostEvidenceSyncDetail: HostRunEvidenceSyncResponse | null;
  hostEvidenceArtifactSearch: string;
  setHostEvidenceArtifactSearch: Dispatch<SetStateAction<string>>;
  hostEvidenceArtifactScope: "all" | "raw" | "support";
  setHostEvidenceArtifactScope: Dispatch<SetStateAction<"all" | "raw" | "support">>;
  selectedHostEvidenceArtifacts: HostEvidenceArtifactSummary[];
  selectedHostEvidenceArtifactCounts: Record<string, number>;
  selectedHostEvidenceArtifactRefs: Record<string, number>;
  selectedHostEvidenceRecovery: HostRunRecoveryResponse | null;
  hostEvidenceSyncsForSelectedRun: HostRunEvidenceSyncRecord[];
  selectedHostEvidenceSync: HostRunEvidenceSyncRecord | null;
  runAction: ProductActionRunner;
  stringArrayValue: (value: unknown, limit?: number) => string[];
  objectArrayValue: (value: unknown, limit?: number) => Array<Record<string, unknown>>;
  onOpenCockpit: () => void;
  onOpenSettings: () => void;
  onOpenReports: () => void;
  onRetryFromAssets: () => void;
}

export interface HostRecoveryPanelProps {
  hostRunRecovery: HostRunRecoveryResponse | null;
  hostRunTargetLabel: (run: HostRunRecord) => string;
  tokenText: (value: unknown) => string;
  llmBudgetTone: (status: string) => string;
  llmRouteLabel: (route: Record<string, unknown>) => string;
  latestRecapHeadline: (recovery: HostRunRecoveryResponse | null) => string;
  memoryNames: (rows?: Array<Record<string, unknown>>) => string;
  recoveryCheckpointInput: string;
  setRecoveryCheckpointInput: Dispatch<SetStateAction<string>>;
  prepareResumeHostRun: (runId?: string, checkpointId?: string) => Promise<unknown>;
  syncHostRunEvidence: (runId?: string) => Promise<unknown>;
  selectedHostRun: HostRunRecord | null;
  selectedHostRunId: string;
  cancelHostRun: (runId: string, terminateProcess?: boolean) => Promise<void>;
  TERMINAL_HOST_RUN_STATUSES: ReadonlySet<string>;
  recoveryNotice: string;
  runAction: ProductActionRunner;
}
