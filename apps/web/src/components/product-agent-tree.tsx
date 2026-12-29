import { ApartmentOutlined } from "@ant-design/icons";
import { Alert, Button, Empty, Skeleton, Tag, Typography } from "antd";
import { useQuery } from "@tanstack/react-query";

import { useI18n } from "../i18n";
import { userFacingErrorMessage } from "../product/error-message";
import { productApi } from "../product/product-api";
import { productQueryKeys } from "../product/product-query-keys";
import type { RunAgentTree } from "../types/product-v3";
import { MarkdownExcerpt } from "./markdown-view";
import { ReadableExcerpt } from "./readable-excerpt";
import {
  runtimeV3ReasoningEffortLabel,
  runtimeV3ContinuityModeLabel,
  runtimeV3PresetLabel,
  runtimeV3RoleLabel,
  runtimeV3StatusLabel,
  runtimeV3StatusTone,
  runtimeV3TaskTypeLabel,
  runtimeV3TargetContextLabel,
  runtimeV3ToneColor,
} from "./runtime-v3-format";

const { Text } = Typography;

export function ProductAgentTree({ runId }: { runId: string }) {
  const { L } = useI18n();
  const query = useQuery({
    queryKey: productQueryKeys.agentTree(runId),
    queryFn: () => productApi.getRunAgentTree(runId),
    enabled: Boolean(runId),
    refetchInterval: 4000,
  });
  if (query.isLoading) return <Skeleton active paragraph={{ rows: 4 }} />;
  if (query.isError) {
    return (
      <Alert
        type="error"
        showIcon
        title={L("r3.tasks.treeLoadFailed")}
        description={userFacingErrorMessage(query.error, L)}
        action={<Button size="small" onClick={() => void query.refetch()}>{L("r3.common.retry")}</Button>}
      />
    );
  }
  const tree = query.data as RunAgentTree | undefined;
  if (!tree || !tree.nodes.length) {
    return <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("r3.tasks.noTree")} />;
  }
  const nodesById = new Map(tree.nodes.map((node) => [node.agent_instance_id, node]));
  const depthOf = (nodeId: string): number => {
    let depth = 0;
    let current = nodesById.get(nodeId)?.parent_agent_instance_id || "";
    const seen = new Set([nodeId]);
    while (current && !seen.has(current) && depth < 4) {
      seen.add(current);
      depth += 1;
      current = nodesById.get(current)?.parent_agent_instance_id || "";
    }
    return depth;
  };
  return (
    <div className="r3-agent-tree" role="tree" aria-label={L("r3.tasks.agentTreeTitle")}>
      {tree.nodes.map((node) => {
        const depth = depthOf(node.agent_instance_id);
        const root = node.agent_instance_id === tree.root_agent_instance_id || !node.parent_agent_instance_id;
        return (
          <div
            key={node.agent_instance_id}
            className={`r3-agent-node${root ? " root" : ""}`}
            style={{ marginLeft: `${depth * 18}px` }}
            role="treeitem"
            aria-level={depth + 1}
          >
            <div className="r3-agent-node-head">
              <ApartmentOutlined aria-hidden />
              <strong>{runtimeV3RoleLabel(L, node.role) || L("r3.tasks.agent.root")}</strong>
              {node.preset_id ? <Tag>{runtimeV3PresetLabel(L, node.preset_id)}</Tag> : null}
              {node.target_context ? <Tag>{runtimeV3TargetContextLabel(L, node.target_context)}</Tag> : null}
              <Tag color={runtimeV3ToneColor(runtimeV3StatusTone(node.status))}>{runtimeV3StatusLabel(L, node.status)}</Tag>
              <Tag color="blue">{node.evidence_count} {L("r3.tasks.evidence")}</Tag>
            </div>
            {node.objective ? (
              <div className="r3-agent-node-objective">
                <MarkdownExcerpt markdown={node.objective} className="r3-agent-node-objective-markdown" />
              </div>
            ) : null}
            <div className="r3-agent-node-meta">
              {node.task_type ? <span>{runtimeV3TaskTypeLabel(L, node.task_type)}</span> : null}
              {node.max_steps > 0 ? <span>{L("r3.tasks.agent.maxSteps")}: {node.max_steps}</span> : null}
              {node.continuity_mode ? <span>{runtimeV3ContinuityModeLabel(L, node.continuity_mode)}</span> : null}
              {node.reasoning_effort ? <span>{L("r3.tasks.agent.reasoningEffort")}: {runtimeV3ReasoningEffortLabel(L, node.reasoning_effort)}</span> : null}
            </div>
            {node.result_summary ? (
              <div className="r3-agent-node-result">
                <Text type="secondary">{L("r3.tasks.agent.result")}</Text>
                <ReadableExcerpt text={node.result_summary} limit={240} />
              </div>
            ) : null}
          </div>
        );
      })}
    </div>
  );
}
