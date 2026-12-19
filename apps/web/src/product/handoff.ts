export const PROFESSIONAL_DRAFT_KEY = "netsec.v3.professionalDraft";
const SELECTED_WORK_SESSION_KEY = "netsec.v3.selectedWorkSession";
const SELECTED_RUN_KEY = "netsec.v3.selectedRun";

export type ProfessionalDraft = {
  projectId: string;
  objective: string;
};

export type AgentDraft = {
  workSessionId: string;
  objective: string;
};

const AGENT_DRAFT_KEY = "netsec.v3.agentDraft";

export function readProfessionalDraft(): ProfessionalDraft | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.sessionStorage.getItem(PROFESSIONAL_DRAFT_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<ProfessionalDraft>;
    const projectId = String(parsed.projectId || "").trim();
    const objective = String(parsed.objective || "").trim();
    return projectId || objective ? { projectId, objective } : null;
  } catch {
    return null;
  }
}

export function writeProfessionalDraft(draft: ProfessionalDraft): void {
  if (typeof window === "undefined") return;
  window.sessionStorage.setItem(PROFESSIONAL_DRAFT_KEY, JSON.stringify(draft));
}

export function clearProfessionalDraft(): void {
  if (typeof window === "undefined") return;
  window.sessionStorage.removeItem(PROFESSIONAL_DRAFT_KEY);
}

export function writeAgentDraft(draft: AgentDraft): void {
  if (typeof window === "undefined") return;
  window.sessionStorage.setItem(AGENT_DRAFT_KEY, JSON.stringify(draft));
}

export function readAgentDraft(): AgentDraft | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.sessionStorage.getItem(AGENT_DRAFT_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<AgentDraft>;
    const workSessionId = String(parsed.workSessionId || "").trim();
    const objective = String(parsed.objective || "").trim();
    return objective ? { workSessionId, objective } : null;
  } catch {
    return null;
  }
}

export function clearAgentDraft(): void {
  if (typeof window === "undefined") return;
  window.sessionStorage.removeItem(AGENT_DRAFT_KEY);
}

export function rememberSelectedWorkSession(kind: "agent_chat" | "professional_task", workSessionId: string): void {
  if (typeof window === "undefined" || !workSessionId) return;
  window.sessionStorage.setItem(SELECTED_WORK_SESSION_KEY, JSON.stringify({ kind, workSessionId }));
}

export function consumeSelectedWorkSession(kind: "agent_chat" | "professional_task"): string {
  if (typeof window === "undefined") return "";
  try {
    const raw = window.sessionStorage.getItem(SELECTED_WORK_SESSION_KEY);
    if (!raw) return "";
    const parsed = JSON.parse(raw) as { kind?: string; workSessionId?: string };
    if (parsed.kind !== kind) return "";
    window.sessionStorage.removeItem(SELECTED_WORK_SESSION_KEY);
    return String(parsed.workSessionId || "").trim();
  } catch {
    return "";
  }
}

export function rememberSelectedRun(runId: string): void {
  if (typeof window === "undefined" || !runId) return;
  window.sessionStorage.setItem(SELECTED_RUN_KEY, runId);
}

export function consumeSelectedRun(): string {
  if (typeof window === "undefined") return "";
  const runId = String(window.sessionStorage.getItem(SELECTED_RUN_KEY) || "").trim();
  window.sessionStorage.removeItem(SELECTED_RUN_KEY);
  return runId;
}
