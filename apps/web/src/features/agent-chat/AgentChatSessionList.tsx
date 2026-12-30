import { Empty } from "antd";
import { useMemo, useState } from "react";

import { PagedItems } from "../../components/paged-items";
import { ResizeHandle, useResizablePanel } from "../../components/resizable-panel";
import { runtimeV3StatusLabel, runtimeV3StatusTone, runtimeV3ToneColor } from "../../components/runtime-v3-format";
import { SessionListToolbar, sortWorkSessions, type SessionSort } from "../../components/session-list-toolbar";
import { useI18n } from "../../i18n";
import type { ProductView, WorkSessionRecord } from "../../types/product-v3";
import { AgentChatSessionCard } from "./AgentChatSessionCard";
import { sessionTitle } from "./agent-chat-support";

export function AgentChatSessionList({
  sessions,
  projects,
  selectedSessionId,
  onSelect,
  onDeleted,
}: {
  sessions: WorkSessionRecord[];
  projects: ProductView[];
  selectedSessionId: string;
  onSelect: (session: WorkSessionRecord) => void;
  onDeleted?: (workSessionId: string) => void;
}) {
  const { L } = useI18n();
  const resize = useResizablePanel({ minHeight: 340, maxHeight: 1560 });
  const [query, setQuery] = useState("");
  const [projectId, setProjectId] = useState("");
  const [sort, setSort] = useState<SessionSort>("recent");
  const projectTitles = useMemo(
    () => new Map(projects.map((project) => [project.project_id, project.title || project.project_id])),
    [projects],
  );
  const filtered = useMemo(() => {
    const needle = query.trim().toLocaleLowerCase();
    const matching = sessions
      .filter((session) => !projectId || session.project_id === projectId)
      .filter((session) => {
        if (!needle) return true;
        const haystack = `${sessionTitle(session, L)} ${projectTitles.get(session.project_id) || ""}`
          .toLocaleLowerCase();
        return haystack.includes(needle);
      });
    return sortWorkSessions(
      matching,
      sort,
      (session) => sessionTitle(session, L),
      (session) => projectTitles.get(session.project_id) || "",
    );
  }, [L, projectId, projectTitles, query, sessions, sort]);
  return (
    <section
      className="panel r3-agent-sessions r3-resizable-panel"
      style={resize.panelStyle}
      aria-label={L("r3.agent.sessionsTitle")}
    >
      <div className="panel-head">
        <div>
          <p className="eyebrow">{L("r3.agent.sessionsTitle")}</p>
          <h2>{L("r3.agent.sessionsTitle")}</h2>
        </div>
      </div>
      <div className="r3-resizable-panel-body">
        <SessionListToolbar
          query={query}
          onQueryChange={setQuery}
          sort={sort}
          onSortChange={setSort}
          searchPlaceholder={L("r3.agent.searchSessions")}
          projects={projects}
          projectId={projectId}
          projectPlaceholder={L("r3.agent.allProjects")}
          onProjectChange={setProjectId}
        />
        {filtered.length ? (
          <PagedItems
            items={filtered}
            pageSize={8}
            className="r3-session-list"
            pagerClassName="product-list-pager"
            resetKey={`${projectId}:${query}:${sort}`}
            getKey={(session) => session.work_session_id}
            renderItem={(session) => (
              <AgentChatSessionCard
                session={session}
                projectTitle={session.project_id
                  ? projectTitles.get(session.project_id) || session.project_id
                  : ""}
                statusText={session.last_run_status ? runtimeV3StatusLabel(L, session.last_run_status) : ""}
                statusColor={session.last_run_status
                  ? runtimeV3ToneColor(runtimeV3StatusTone(session.last_run_status))
                  : undefined}
                selected={session.work_session_id === selectedSessionId}
                onSelect={onSelect}
                onDeleted={onDeleted}
              />
            )}
          />
        ) : (
          <Empty image={Empty.PRESENTED_IMAGE_SIMPLE}
            description={L(query.trim() || projectId ? "r3.agent.noMatchingSessions" : "r3.agent.emptySessions")} />
        )}
      </div>
      <ResizeHandle label={L("r3.agent.resizeSessions")} {...resize.handleProps} />
    </section>
  );
}
