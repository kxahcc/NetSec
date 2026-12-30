import { Typography } from "antd";

import { ProductAgentTree } from "../../components/product-agent-tree";
import { ProductContextInspector } from "../../components/product-context-inspector";
import { ProductDecisionPanel } from "../../components/product-decision-panel";
import { RuntimeV3RunControls } from "../../components/runtime-v3-run-controls";
import { ResizeHandle, useResizablePanel } from "../../components/resizable-panel";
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
  const resize = useResizablePanel({ minHeight: 420, maxHeight: 1680 });
  return (
    <aside className="panel r3-agent-rail r3-resizable-panel" style={resize.panelStyle}>
      <div className="panel-head">
        <div>
          <p className="eyebrow">{L("r3.agent.contextTitle")}</p>
          <h2>{L("r3.agent.contextTitle")}</h2>
        </div>
      </div>
      <div className="r3-resizable-panel-body">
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
      </div>
      <ResizeHandle label={L("r3.agent.resizeContext")} {...resize.handleProps} />
    </aside>
  );
}
