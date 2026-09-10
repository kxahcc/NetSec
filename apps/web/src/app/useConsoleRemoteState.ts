import { useConsoleEphemeralState } from "./useConsoleEphemeralState";
import { useConsoleQueryActions } from "./useConsoleQueryActions";
import { useConsoleQueryState } from "./useConsoleQueryState";
import type { WorkspaceId } from "../product/workspaces";

/**
 * Console state facade.
 *
 * API resources come from TanStack Query, cache updates come from the matching
 * query actions, and only UI-local operation results use React state. Keeping
 * the facade lets feature hooks migrate independently without recreating a
 * second remote-state store.
 */
export function useConsoleRemoteState({
  currentEngagementId,
  blankConversationIntent,
  selectedMissionId,
  selectedConversationId,
  responseLanguage,
  activeWorkspace,
  selectedRuntimeSessionId,
  selectedRuntimeSessionTaskId,
}: {
  currentEngagementId: string;
  blankConversationIntent: boolean;
  selectedMissionId: string;
  selectedConversationId: string;
  responseLanguage: string;
  activeWorkspace: WorkspaceId;
  selectedRuntimeSessionId: string;
  selectedRuntimeSessionTaskId: string;
}) {
  const queryState = useConsoleQueryState({
    currentEngagementId,
    blankConversationIntent,
    selectedMissionId,
    selectedConversationId,
    responseLanguage,
    activeWorkspace,
    selectedRuntimeSessionId,
    selectedRuntimeSessionTaskId,
  });
  const queryActions = useConsoleQueryActions({
    currentEngagementId,
    selectedMissionId,
    selectedConversationId,
    responseLanguage,
  });
  const ephemeral = useConsoleEphemeralState();

  function resetEngagementWorkspace() {
    queryActions.resetServerWorkspace();
    ephemeral.resetEphemeralWorkspace();
  }

  return {
    ...queryState,
    ...queryActions,
    ...ephemeral,
    operatorIntakePlan: ephemeral.operatorIntakePlan ?? queryState.operatorIntakePlan,
    resetEngagementWorkspace,
  };
}
