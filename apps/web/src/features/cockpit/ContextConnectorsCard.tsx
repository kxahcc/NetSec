import { Button } from "antd";

import { Badge } from "../../components/ui";
import type { AgentRuntimeSessionCockpitResponse } from "../../types";
import type { Localizer } from "./cockpitTypes";

export function ContextConnectorsCard({ L, cockpit, onOpenWorkspace }: {
  L: Localizer;
  cockpit: AgentRuntimeSessionCockpitResponse | null;
  onOpenWorkspace: (workspace: string) => void;
}) {
  const knowledgeCount = cockpit?.context_connectors?.active_knowledge_source_count || 0;
  const skillCount = cockpit?.context_connectors?.approved_skill_count || 0;
  const referenceCount = cockpit?.context_connectors?.retrieved_knowledge_ref_count || 0;

  return (
    <section className="inspector-card context-status-card">
      <div className="inspector-head">
        <div><p className="eyebrow">{L("上下文", "Context")}</p><h3>Knowledge / Skills</h3></div>
        <Badge tone="ok">{L("自动连接", "Auto-linked")}</Badge>
      </div>
      <div className="summary-strip inspector-summary">
        <Button size="small" type="text" onClick={() => onOpenWorkspace("knowledge")}>{knowledgeCount} {L("知识源", "Knowledge")}</Button>
        <Button size="small" type="text" onClick={() => onOpenWorkspace("skills")}>{skillCount} Skills</Button>
        <span>{referenceCount} {L("引用", "refs")}</span>
      </div>
    </section>
  );
}
