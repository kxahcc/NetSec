import { useI18n } from "../../i18n";
import type { ProductView } from "../../types/product-v3";
import { AgentChatWelcome } from "./AgentChatWelcome";
import { AgentObjectiveComposer } from "./AgentObjectiveComposer";
import { AgentRunContextControls, type AgentRunContextControlsProps } from "./AgentRunContextControls";
import { PlanProposalInbox } from "./PlanProposalInbox";
import { AgentQuickStartLauncher } from "../projects/AgentQuickStartLauncher";

export function AgentMissionDeck({
  currentProject,
  currentProjectId,
  selectedSessionId,
  objective,
  sending,
  onObjectiveChange,
  onSubmit,
  onOpenTasks,
  runContext,
}: {
  currentProject: ProductView | null;
  currentProjectId: string;
  selectedSessionId: string;
  objective: string;
  sending: boolean;
  onObjectiveChange: (value: string) => void;
  onSubmit: () => void;
  onOpenTasks: () => void;
  runContext: AgentRunContextControlsProps;
}) {
  const { L } = useI18n();
  return (
    <section className="span-12 panel g54p-agent-command-deck" aria-label={L("g54p.agent.welcomeEyebrow")}>
      <AgentChatWelcome projectTitle={currentProject?.title || ""} />
      {currentProjectId ? (
        <PlanProposalInbox projectId={currentProjectId} workSessionId={selectedSessionId} />
      ) : null}
      <AgentRunContextControls {...runContext} />
      <AgentObjectiveComposer
        objective={objective}
        onObjectiveChange={onObjectiveChange}
        sending={sending}
        onSubmit={onSubmit}
        variant="hero"
        submitDisabled={runContext.targetContext === "competition" && !runContext.adapterId}
      />
      {currentProject && !objective.trim() ? (
        <AgentQuickStartLauncher project={currentProject} onLaunched={onOpenTasks} />
      ) : null}
    </section>
  );
}
