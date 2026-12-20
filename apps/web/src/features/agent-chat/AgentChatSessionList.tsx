import { Empty, Tag, Typography } from "antd";
import { useMemo } from "react";

import {
  runtimeV3StatusLabel,
  runtimeV3StatusTone,
  runtimeV3ToneColor,
} from "../../components/runtime-v3-format";
import { useI18n } from "../../i18n";
import { formatTimestamp } from "../../product/time-format";
import type { ProductView, WorkSessionRecord } from "../../types/product-v3";
import { sessionTitle } from "./agent-chat-support";

const { Text } = Typography;

export function AgentChatSessionList({
  sessions,
  projects,
  selectedSessionId,
  onSelect,
}: {
  sessions: WorkSessionRecord[];
  projects: ProductView[];
  selectedSessionId: string;
  onSelect: (session: WorkSessionRecord) => void;
}) {
  const { L } = useI18n();
  const groupedSessions = useMemo(() => {
    const groups = new Map<string, WorkSessionRecord[]>();
    for (const session of sessions) {
      const key = session.project_id || "__unbound__";
      groups.set(key, [...(groups.get(key) || []), session]);
    }
    return [...groups.entries()].sort(([left], [right]) => {
      if (left === "__unbound__") return 1;
      if (right === "__unbound__") return -1;
      return left.localeCompare(right);
    });
  }, [sessions]);

  return (
    <section className="panel r3-agent-sessions" aria-label={L("r3.agent.sessionsTitle")}>
      <div className="panel-head">
        <div>
          <p className="eyebrow">{L("r3.agent.sessionsTitle")}</p>
          <h2>{L("r3.agent.sessionsTitle")}</h2>
        </div>
      </div>
      {groupedSessions.length ? groupedSessions.map(([projectId, items]) => (
        <div className="r3-session-group" key={projectId}>
          <Text type="secondary" className="r3-group-label">
            {projectId === "__unbound__"
              ? L("r3.agent.unboundGroup")
              : projects.find((item) => item.project_id === projectId)?.title || projectId}
          </Text>
          {items.map((session) => (
            <button
              key={session.work_session_id}
              type="button"
              className={`r3-session-card${session.work_session_id === selectedSessionId ? " selected" : ""}`}
              aria-pressed={session.work_session_id === selectedSessionId}
              onClick={() => onSelect(session)}
            >
              <strong>{sessionTitle(session, L)}</strong>
              <div className="r3-agent-session-meta">
                {session.last_run_status ? (
                  <Tag color={runtimeV3ToneColor(runtimeV3StatusTone(session.last_run_status))}>
                    {runtimeV3StatusLabel(L, session.last_run_status)}
                  </Tag>
                ) : <Tag>{L("r3.agent.notStarted")}</Tag>}
                <Text type="secondary">
                  {formatTimestamp(session.last_run_at || session.updated_at)}
                </Text>
              </div>
            </button>
          ))}
        </div>
      )) : <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("r3.agent.emptySessions")} />}
    </section>
  );
}
