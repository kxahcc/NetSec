export const PROFESSIONAL_DRAFT_KEY = "netsec.v3.professionalDraft";
const SELECTED_WORK_SESSION_KEY = "netsec.v3.selectedWorkSession";
const SELECTED_RUN_KEY = "netsec.v3.selectedRun";
const LEGACY_AGENT_DRAFT_KEY = "netsec.v3.agentDraft";
const PROFESSIONAL_DRAFT_POINTER_KEY = "netsec.v3.professionalDraft.lastScope";
const AGENT_DRAFT_POINTER_KEY = "netsec.v3.agentDraft.lastScope";

export type ProfessionalDraft = {
  projectId: string;
  objective: string;
  title?: string;
  task_type?: string;
  preset_id?: string;
  role_profile_id?: string;
  target_context?: "lab" | "live" | "competition";
  continuity_mode?: "single_run" | "sustained";
  verification_mode?: "report" | "flag" | "evaluator" | "trace" | "repair";
  environment_profile?: string;
  capability_packs?: string[];
  adapter_id?: string;
  task_package?: string;
  max_steps?: number;
  max_cost_usd?: number | null;
  max_uncached_tokens?: number | null;
  max_tool_calls?: number | null;
  model_choice_id?: string;
  reasoning_effort?: string;
  memory_mode?: "disabled" | "read" | "read_write" | "";
  target?: string;
  resource_scope_targets?: string[];
};

export type AgentDraft = {
  projectId?: string;
  workSessionId: string;
  objective: string;
};

export type DraftScope = {
  projectId?: string;
  sessionId?: string;
};

type StoredScope = {
  projectId: string;
  sessionId: string;
};

function draftKey(kind: "professional" | "agent", scope: StoredScope): string {
  return `netsec.v3.draft.v2.${kind}.${encodeURIComponent(scope.projectId || "__unbound__")}.${encodeURIComponent(scope.sessionId || "__new__")}`;
}

function normalizeScope(scope: DraftScope | undefined, fallbackProjectId = ""): StoredScope {
  return {
    projectId: String(scope?.projectId ?? fallbackProjectId ?? "").trim() || "__unbound__",
    sessionId: String(scope?.sessionId || "").trim() || "__new__",
  };
}

function saveDraft(kind: "professional" | "agent", scope: StoredScope, payload: unknown): void {
  if (typeof window === "undefined") return;
  window.sessionStorage.setItem(draftKey(kind, scope), JSON.stringify(payload));
  const pointerKey = kind === "professional" ? PROFESSIONAL_DRAFT_POINTER_KEY : AGENT_DRAFT_POINTER_KEY;
  window.sessionStorage.setItem(pointerKey, JSON.stringify(scope));
}

function loadScopedDraft<T>(kind: "professional" | "agent", scope: DraftScope | undefined): T | null {
  if (typeof window === "undefined") return null;
  const pointerKey = kind === "professional" ? PROFESSIONAL_DRAFT_POINTER_KEY : AGENT_DRAFT_POINTER_KEY;
  let storedScope = normalizeScope(scope);
  if (!scope?.projectId && !scope?.sessionId) {
    try {
      const rawPointer = window.sessionStorage.getItem(pointerKey);
      if (rawPointer) {
        const parsed = JSON.parse(rawPointer) as Partial<StoredScope>;
        storedScope = {
          projectId: String(parsed.projectId || "__unbound__"),
          sessionId: String(parsed.sessionId || "__new__"),
        };
      }
    } catch {
      storedScope = normalizeScope(scope);
    }
  }
  const raw = window.sessionStorage.getItem(draftKey(kind, storedScope));
  if (!raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

function clearScopedDraft(kind: "professional" | "agent", scope: DraftScope | undefined): void {
  if (typeof window === "undefined") return;
  const pointerKey = kind === "professional" ? PROFESSIONAL_DRAFT_POINTER_KEY : AGENT_DRAFT_POINTER_KEY;
  let storedScope = normalizeScope(scope);
  if (!scope?.projectId && !scope?.sessionId) {
    const loaded = loadScopedDraft<unknown>(kind, undefined);
    if (loaded) {
      try {
        const parsed = JSON.parse(window.sessionStorage.getItem(pointerKey) || "{}") as Partial<StoredScope>;
        storedScope = {
          projectId: String(parsed.projectId || "__unbound__"),
          sessionId: String(parsed.sessionId || "__new__"),
        };
      } catch {
        // Keep the normalized empty scope so the cleanup remains deterministic.
      }
    }
  }
  window.sessionStorage.removeItem(draftKey(kind, storedScope));
  try {
    const rawPointer = window.sessionStorage.getItem(pointerKey);
    if (rawPointer) {
      const pointer = JSON.parse(rawPointer) as Partial<StoredScope>;
      if (
        String(pointer.projectId || "__unbound__") === storedScope.projectId
        && String(pointer.sessionId || "__new__") === storedScope.sessionId
      ) {
        window.sessionStorage.removeItem(pointerKey);
      }
    }
  } catch {
    window.sessionStorage.removeItem(pointerKey);
  }
}

export function readProfessionalDraft(scope?: DraftScope): ProfessionalDraft | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.sessionStorage.getItem(PROFESSIONAL_DRAFT_KEY);
    const scoped = loadScopedDraft<ProfessionalDraft>("professional", scope);
    if (scoped) {
      const projectId = String(scoped.projectId || "").trim();
      const objective = String(scoped.objective || "").trim();
      return projectId || objective || scoped.title
        ? { ...scoped, projectId, objective }
        : null;
    }
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<ProfessionalDraft>;
    const projectId = String(parsed.projectId || "").trim();
    const objective = String(parsed.objective || "").trim();
    if (!projectId && !objective) return null;
    saveDraft("professional", normalizeScope(scope, projectId), { projectId, objective });
    return { projectId, objective };
  } catch {
    return null;
  }
}

export function writeProfessionalDraft(draft: ProfessionalDraft, scope?: DraftScope): void {
  if (typeof window === "undefined") return;
  saveDraft("professional", normalizeScope(scope, draft.projectId), draft);
}

export function clearProfessionalDraft(scope?: DraftScope): void {
  if (typeof window === "undefined") return;
  clearScopedDraft("professional", scope);
  window.sessionStorage.removeItem(PROFESSIONAL_DRAFT_KEY);
}

export function writeAgentDraft(draft: AgentDraft, scope?: DraftScope): void {
  if (typeof window === "undefined") return;
  saveDraft("agent", normalizeScope(scope, draft.projectId), draft);
}

export function readAgentDraft(scope?: DraftScope): AgentDraft | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.sessionStorage.getItem(LEGACY_AGENT_DRAFT_KEY);
    const scoped = loadScopedDraft<AgentDraft>("agent", scope);
    if (scoped) {
      const workSessionId = String(scoped.workSessionId || "").trim();
      const objective = String(scoped.objective || "").trim();
      return objective ? { projectId: String(scoped.projectId || ""), workSessionId, objective } : null;
    }
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<AgentDraft>;
    const projectId = String(parsed.projectId || "").trim();
    const workSessionId = String(parsed.workSessionId || "").trim();
    const objective = String(parsed.objective || "").trim();
    if (!objective) return null;
    const migrated = { projectId, workSessionId, objective };
    saveDraft("agent", normalizeScope(scope, projectId), migrated);
    return migrated;
  } catch {
    return null;
  }
}

export function clearAgentDraft(scope?: DraftScope): void {
  if (typeof window === "undefined") return;
  clearScopedDraft("agent", scope);
  window.sessionStorage.removeItem(LEGACY_AGENT_DRAFT_KEY);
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
