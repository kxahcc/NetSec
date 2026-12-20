import { useEffect, useRef } from "react";

import { readAgentDraft, writeAgentDraft, type AgentDraft } from "../../product/handoff";

export function useAgentChatDraft({
  currentProjectId,
  selectedSessionId,
  objective,
  setObjective,
  onRestore,
}: {
  currentProjectId: string;
  selectedSessionId: string;
  objective: string;
  setObjective: (value: string) => void;
  onRestore: (draft: AgentDraft) => void;
}) {
  const scopeHydratedRef = useRef(false);
  const draftRestoredRef = useRef(false);
  const restoreRef = useRef(onRestore);
  restoreRef.current = onRestore;

  useEffect(() => {
    if (draftRestoredRef.current) return;
    draftRestoredRef.current = true;
    const draft = readAgentDraft({ projectId: currentProjectId });
    if (draft) restoreRef.current(draft);
  }, [currentProjectId]);

  useEffect(() => {
    if (!scopeHydratedRef.current) {
      scopeHydratedRef.current = true;
      return;
    }
    const draft = readAgentDraft({ projectId: currentProjectId, sessionId: selectedSessionId });
    setObjective(draft?.objective || "");
  }, [currentProjectId, selectedSessionId, setObjective]);

  useEffect(() => {
    if (!objective.trim()) return;
    writeAgentDraft(
      { projectId: currentProjectId, workSessionId: selectedSessionId, objective },
      { projectId: currentProjectId, sessionId: selectedSessionId },
    );
  }, [currentProjectId, objective, selectedSessionId]);

  return (sessionId = selectedSessionId, text = objective): void => {
    if (!text.trim()) return;
    writeAgentDraft(
      { projectId: currentProjectId, workSessionId: sessionId, objective: text },
      { projectId: currentProjectId, sessionId },
    );
  };
}
