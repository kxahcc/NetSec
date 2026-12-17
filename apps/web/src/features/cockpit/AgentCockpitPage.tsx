import { RuntimeV3RunsPanel } from "../../components/runtime-v3-runs-panel";
import type { ActionRequest, ActionRequestDecision, AgentActionCandidate } from "../../types";

type AgentCockpitPageProps = {
  currentEngagementId: string;
  onPromptChange: (value: string) => void;
  onTargetOverridesChange: (values: string[]) => void;
  onPrepareHandoff?: (assetIds: string[]) => void;
  onDecideActionRequest?: (request: ActionRequest, decision: ActionRequestDecision) => void;
  onRetryAgentAction?: (action: AgentActionCandidate) => void;
  onRejectAgentAction?: (action: AgentActionCandidate) => void;
  [key: string]: any;
};

export function AgentCockpitPage(props: AgentCockpitPageProps) {
  return (
    <div className="span-12 runtime-v3-page-stack">
      <RuntimeV3RunsPanel engagementId={props.currentEngagementId} />
    </div>
  );
}
