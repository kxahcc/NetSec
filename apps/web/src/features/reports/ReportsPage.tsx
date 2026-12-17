import { RuntimeV3RunsPanel } from "../../components/runtime-v3-runs-panel";
import type { Mission } from "../../types";

type ReportsPageProps = {
  currentEngagementId: string;
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
  t: (key: string) => string;
  onSelectMission: (mission: Mission) => void;
  onSelectReport: (mission: Mission) => Promise<unknown> | unknown;
  [key: string]: any;
};

export function ReportsPage({ currentEngagementId }: ReportsPageProps) {
  return (
    <div className="span-12 runtime-v3-page-stack">
      <RuntimeV3RunsPanel engagementId={currentEngagementId} showComposer={false} />
    </div>
  );
}
