import { RuntimeV3RunsPanel } from "../../components/runtime-v3-runs-panel";
import type { ConversationRecord, Mission } from "../../types";
import type { WorkspaceTarget } from "./task-center-support";

type TaskCenterPageProps = {
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
  t: (key: string) => string;
  engagementId: string;
  onSelectEngagement: (engagementId: string) => void;
  onSelectMission: (mission: Mission, conversationId?: string) => Promise<unknown> | unknown;
  onSelectConversation: (conversation: ConversationRecord) => Promise<unknown> | unknown;
  onOpenWorkspace: (workspace: WorkspaceTarget) => void;
  onOpenReport: (mission: Mission) => Promise<unknown> | unknown;
  onControlProjectLifecycle: (
    engagementId: string,
    action: "cancel" | "restore",
  ) => Promise<unknown> | unknown;
  [key: string]: any;
};

export function TaskCenterPage({ engagementId }: TaskCenterPageProps) {
  return (
    <div className="span-12 runtime-v3-page-stack">
      <RuntimeV3RunsPanel engagementId={engagementId} />
    </div>
  );
}
