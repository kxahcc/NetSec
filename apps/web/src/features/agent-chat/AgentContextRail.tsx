import { Typography } from "antd";

import { ProductAgentTree } from "../../components/product-agent-tree";
import { ProductContextInspector } from "../../components/product-context-inspector";
import { ProductDecisionPanel } from "../../components/product-decision-panel";
import { RuntimeV3RunControls } from "../../components/runtime-v3-run-controls";
import { useI18n } from "../../i18n";
import type { RuntimeV3RunViewModel } from "../../types/runtime-v3";

const { Text } = Typography;

export function AgentContextRail({
  runView,
  activeRunId,
}: {
  runView: RuntimeV3RunViewModel | null;
  activeRunId: string;
}) {
  const { L } = useI18n();
  return (
    <aside className="panel r3-agent-rail">
      <div className="panel-head">
        <div>
          <p className="eyebrow">{L("r3.agent.contextTitle")}</p>
          <h2>{L("r3.agent.contextTitle")}</h2>
        </div>
      </div>
      <RuntimeV3RunControls
        runId={activeRunId}
        status={runView?.summary.status || ""}
        summary={runView?.summary}
      />
      <ProductContextInspector view={runView} />
      <div className="r3-rail-section">
        <Text strong>{L("r3.agent.decisionTitle")}</Text>
        <ProductDecisionPanel view={runView} />
      </div>
      <div className="r3-rail-section">
        <Text strong>{L("r3.agent.agentTreeTitle")}</Text>
        {activeRunId ? (
          <ProductAgentTree runId={activeRunId} />
        ) : (
          <Text type="secondary">{L("r3.agent.contextNoRun")}</Text>
        )}
      </div>
    </aside>
  );
}
