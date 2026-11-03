import { useEffect, useRef, useState, type ReactNode } from "react";
import { Badge, Space, Tag, Tooltip, Typography } from "antd";

import { api } from "../../api";
import { useI18n } from "../../i18n";
import { AdvancedSection } from "../../components/product-workspace";
import { workerLabel } from "../../components/agent-conversation-labels";
import type { AgentGraphSnapshot } from "../../types";
import { compact } from "../../ui-format";
import { formatTimestamp } from "../../product/time-format";

const STATUS_TONE: Record<string, string> = {
  running: "blue",
  waiting: "gold",
  completed: "green",
  stopped: "default",
  failed: "red",
  crashed: "red",
};

const STATUS_LABEL = (L: (k: string) => string): Record<string, string> => ({
  running: L("ui.agentStatus.running"),
  waiting: L("ui.agentStatus.waiting"),
  completed: L("ui.agentStatus.completed"),
  stopped: L("ui.agentStatus.stopped"),
  failed: L("ui.agentStatus.failed"),
  crashed: L("ui.agentStatus.crashed"),
});

type AgentEventRow = {
  event_type: string;
  summary: string;
  created_at: string;
};

export function AgentGraphPanel({
  engagementId,
  live = false,
}: {
  engagementId: string;
  live?: boolean;
}) {
  const { L } = useI18n();
  const [graph, setGraph] = useState<AgentGraphSnapshot | null>(null);
  const [error, setError] = useState("");
  const [selectedAgentId, setSelectedAgentId] = useState<string | null>(null);
  const [agentEvents, setAgentEvents] = useState<AgentEventRow[]>([]);
  const loadInFlight = useRef(false);
  const selectedAgentLoadInFlight = useRef(false);

  useEffect(() => {
    if (!engagementId) return;
    let cancelled = false;
    const load = async () => {
      if (loadInFlight.current) return;
      loadInFlight.current = true;
      try {
        const payload = await api.agentGraph(engagementId);
        if (!cancelled) {
          setGraph(payload as AgentGraphSnapshot);
          setError("");
        }
      } catch (exc) {
        if (!cancelled) setError(String(exc));
      } finally {
        loadInFlight.current = false;
      }
    };
    load();
    const timer = live ? window.setInterval(load, 10000) : null;
    return () => {
      cancelled = true;
      if (timer !== null) window.clearInterval(timer);
    };
  }, [engagementId, live]);

  useEffect(() => {
    if (!engagementId || !selectedAgentId) {
      setAgentEvents([]);
      return;
    }
    let cancelled = false;
    const load = async () => {
      if (selectedAgentLoadInFlight.current) return;
      selectedAgentLoadInFlight.current = true;
      try {
        const payload = await api.agentGraphAgentEvents(engagementId, selectedAgentId, 30);
        if (!cancelled) {
          setAgentEvents((payload as { events: AgentEventRow[] }).events || []);
        }
      } catch {
        if (!cancelled) setAgentEvents([]);
      } finally {
        selectedAgentLoadInFlight.current = false;
      }
    };
    load();
    const timer = live ? window.setInterval(load, 10000) : null;
    return () => {
      cancelled = true;
      if (timer !== null) window.clearInterval(timer);
    };
  }, [engagementId, live, selectedAgentId]);

  if (!graph || (graph.agents.length === 0 && !error)) return null;

  const renderTree = (parentId: string | null, depth: number): ReactNode[] => {
    const children = graph.agents.filter((agent) => (agent.parent_id || null) === parentId);
    return children.map((agent) => (
      <div key={agent.agent_id} style={{ marginLeft: depth ? 14 : 0, marginTop: 6 }}>
        <Space size={6} wrap>
          <Badge color={STATUS_TONE[agent.status] ?? "default"} text={STATUS_LABEL(L)[agent.status] ?? agent.status} />
          <Typography.Text strong={depth === 0}>{agent.name}</Typography.Text>
          <Tooltip title={agent.agent_id}>
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {L("generated.technicalDetail")}
            </Typography.Text>
          </Tooltip>
          {agent.pending_message_count > 0 ? (
            <Tag color="orange">{L("ui.pendingMessages", { count: agent.pending_message_count })}</Tag>
          ) : null}
        </Space>
        <div style={{ marginTop: 2 }}>
          {agent.skills.length > 0
            ? agent.skills.map((skill) => (
                <Tooltip key={skill} title={skill}>
                  <Tag style={{ fontSize: 11 }}>
                    {compact(skill.replace(/[_-]+/g, " "), 28)}
                  </Tag>
                </Tooltip>
              ))
            : null}
          {agent.metadata.subagent_profile ? (
            <Tooltip title={String(agent.metadata.subagent_profile)}>
              <Tag color="blue" style={{ fontSize: 11 }}>
                {L("generated.roleProfile")}: {workerLabel(String(agent.metadata.subagent_profile), L)}
              </Tag>
            </Tooltip>
          ) : null}
          {agent.metadata.evidence_namespace ? (
            <Tooltip title={String(agent.metadata.evidence_namespace)}>
              <Tag style={{ fontSize: 11 }}>
                {L("generated.evidence")}: {compact(String(agent.metadata.evidence_namespace), 28)}
              </Tag>
            </Tooltip>
          ) : null}
          <Typography.Link
            onClick={() => setSelectedAgentId(selectedAgentId === agent.agent_id ? null : agent.agent_id)}
            style={{ fontSize: 11, marginLeft: 4 }}
          >
            {selectedAgentId === agent.agent_id ? L("ui.collapseEvents") : L("ui.viewEvents")}
          </Typography.Link>
        </div>
        {selectedAgentId === agent.agent_id ? (
          <div style={{ marginTop: 4, paddingLeft: 8, borderLeft: "2px solid #333" }}>
            {agentEvents.length ? (
              agentEvents.map((event, index) => (
                <div key={`${event.created_at}-${index}`} style={{ fontSize: 11, color: "#bbb", marginBottom: 4 }}>
                  <span style={{ color: "#888" }}>{formatTimestamp(event.created_at)}</span>{" "}
                  <span>{event.summary}</span>
                </div>
              ))
            ) : (
              <Typography.Text type="secondary" style={{ fontSize: 11 }}>
                {L("ui.noEvents")}
              </Typography.Text>
            )}
          </div>
        ) : null}
        {renderTree(agent.agent_id, depth + 1)}
      </div>
    ));
  };

  const roots =
    graph.roots.length > 0
      ? graph.roots
      : graph.agents.filter((agent) => !agent.parent_id).map((agent) => agent.agent_id);
  const orphanIds = graph.agents
    .filter((agent) => agent.parent_id && !graph.agents.some((item) => item.agent_id === agent.parent_id))
    .map((agent) => agent.agent_id);
  const renderRoot = (rootId: string) => {
    const agent = graph.agents.find((item) => item.agent_id === rootId);
    if (!agent) return null;
    return renderTree(agent.agent_id, 0);
  };

  return (
    <AdvancedSection title={L("ui.agentGraphTitle")} className="compact-advanced">
      {error ? (
        <Typography.Text type="danger" style={{ fontSize: 12 }}>
          {L("ui.agentGraphLoadFailed", { error })}
        </Typography.Text>
      ) : (
        <>
          <Space size={8} wrap style={{ marginBottom: 6 }}>
            {Object.entries(graph.summary)
              .filter(([key]) => key !== "total")
              .map(([key, value]) => (
                <Tag key={key} color={STATUS_TONE[key] ?? "default"}>
                  {STATUS_LABEL(L)[key] ?? key.replace(/[_-]+/g, " ")}: {value}
                </Tag>
              ))}
          </Space>
          <div style={{ maxHeight: 320, overflowY: "auto" }}>
            {roots.map((rootId) => renderRoot(rootId))}
            {orphanIds.map((agentId) => renderRoot(agentId))}
            {graph.agents.length === 0 ? (
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                {L("ui.noSubagents")}
              </Typography.Text>
            ) : null}
          </div>
        </>
      )}
    </AdvancedSection>
  );
}
