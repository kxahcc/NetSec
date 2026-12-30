import {
  sortWorkSessions,
  type SessionSort,
} from "../../components/session-list-toolbar";
import type { ProductView, WorkSessionRecord } from "../../types/product-v3";
import { sessionTitle } from "./agent-chat-support";

export function filterAgentChatSessions({
  sessions,
  projects,
  projectId,
  query,
  sort,
  L,
}: {
  sessions: WorkSessionRecord[];
  projects: ProductView[];
  projectId: string;
  query: string;
  sort: SessionSort;
  L: (key: string) => string;
}): WorkSessionRecord[] {
  const projectTitles = new Map(
    projects.map((project) => [project.project_id, project.title || project.project_id]),
  );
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
}
