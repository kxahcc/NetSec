import { Empty, Input, Select, Tag, Typography } from "antd";
import { useMemo, useState } from "react";
import { PagedItems } from "../../components/paged-items";
import { runtimeV3StatusLabel, runtimeV3StatusTone, runtimeV3ToneColor } from "../../components/runtime-v3-format";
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
  const [query, setQuery] = useState("");
  const [projectId, setProjectId] = useState("");
  const projectTitles = useMemo(
    () => new Map(projects.map((project) => [project.project_id, project.title || project.project_id])),
    [projects],
  );
  const filtered = useMemo(() => {
    const needle = query.trim().toLocaleLowerCase();
    return [...sessions]
      .filter((session) => !projectId || session.project_id === projectId)
      .filter((session) => {
        if (!needle) return true;
        const haystack = `${sessionTitle(session, L)} ${projectTitles.get(session.project_id) || ""}`.toLocaleLowerCase();
        return haystack.includes(needle);
      })
      .sort((left, right) => String(right.last_run_at || right.updated_at).localeCompare(String(left.last_run_at || left.updated_at)));
  }, [L, projectId, projectTitles, query, sessions]);
  return (
    <section className="panel r3-agent-sessions" aria-label={L("r3.agent.sessionsTitle")}>
      <div className="panel-head">
        <div>
          <p className="eyebrow">{L("r3.agent.sessionsTitle")}</p>
          <h2>{L("r3.agent.sessionsTitle")}</h2>
        </div>
      </div>
      <div className="r3-agent-session-toolbar">
        <Input.Search
          allowClear
          size="small"
          value={query}
          placeholder={L("r3.agent.searchSessions")}
          onChange={(event) => setQuery(event.target.value)}
        />
        <Select
          allowClear
          size="small"
          value={projectId || undefined}
          placeholder={L("r3.agent.allProjects")}
          options={projects.map((project) => ({ value: project.project_id, label: project.title || project.project_id }))}
          onChange={(value) => setProjectId(value || "")}
        />
      </div>
      {filtered.length ? (
        <PagedItems
          items={filtered}
          pageSize={8}
          className="r3-session-list"
          pagerClassName="product-list-pager"
          resetKey={`${projectId}:${query}`}
          getKey={(session) => session.work_session_id}
          renderItem={(session) => (
            <button
              type="button"
              className={`r3-session-card${session.work_session_id === selectedSessionId ? " selected" : ""}`}
              aria-pressed={session.work_session_id === selectedSessionId}
              onClick={() => onSelect(session)}
            >
              <span className="r3-session-project">
                {session.project_id ? projectTitles.get(session.project_id) || session.project_id : L("r3.agent.unboundGroup")}
              </span>
              <strong>{sessionTitle(session, L)}</strong>
              <div className="r3-agent-session-meta">
                {session.last_run_status ? (
                  <Tag color={runtimeV3ToneColor(runtimeV3StatusTone(session.last_run_status))}>
                    {runtimeV3StatusLabel(L, session.last_run_status)}
                  </Tag>
                ) : <Tag>{L("r3.agent.notStarted")}</Tag>}
                <Text type="secondary">{formatTimestamp(session.last_run_at || session.updated_at)}</Text>
              </div>
            </button>
          )}
        />
      ) : <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("r3.agent.emptySessions")} />}
    </section>
  );
}
