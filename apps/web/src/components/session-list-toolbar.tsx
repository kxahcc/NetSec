import { Input, Select } from "antd";

import { useI18n } from "../i18n";
import type { ProductView, WorkSessionRecord } from "../types/product-v3";
import { ProjectQuickSelect } from "./project-quick-select";

export type SessionSort = "recent" | "name" | "status" | "project";

const STATUS_ORDER: Record<string, number> = {
  running: 0,
  paused: 1,
  planned: 2,
  partial: 3,
  failed: 4,
  succeeded: 5,
  cancelled: 6,
};

export function sortWorkSessions(
  sessions: WorkSessionRecord[],
  sort: SessionSort,
  titleOf: (session: WorkSessionRecord) => string,
  projectTitleOf: (session: WorkSessionRecord) => string = () => "",
): WorkSessionRecord[] {
  const recent = (session: WorkSessionRecord) => String(session.last_run_at || session.updated_at || "");
  return [...sessions].sort((left, right) => {
    if (sort === "name") return titleOf(left).localeCompare(titleOf(right));
    if (sort === "project") {
      return projectTitleOf(left).localeCompare(projectTitleOf(right)) || recent(right).localeCompare(recent(left));
    }
    if (sort === "status") {
      const leftRank = STATUS_ORDER[left.last_run_status] ?? 99;
      const rightRank = STATUS_ORDER[right.last_run_status] ?? 99;
      return leftRank - rightRank || recent(right).localeCompare(recent(left));
    }
    return recent(right).localeCompare(recent(left));
  });
}

export function SessionListToolbar({
  query,
  onQueryChange,
  sort,
  onSortChange,
  searchPlaceholder,
  projects,
  projectId,
  projectPlaceholder,
  onProjectChange,
}: {
  query: string;
  onQueryChange: (value: string) => void;
  sort: SessionSort;
  onSortChange: (value: SessionSort) => void;
  searchPlaceholder: string;
  projects?: ProductView[];
  projectId?: string;
  projectPlaceholder?: string;
  onProjectChange?: (value: string) => void;
}) {
  const { L } = useI18n();
  const sorts: Array<{ value: SessionSort; label: string }> = [
    { value: "recent", label: L("r3.common.sortRecent") },
    { value: "name", label: L("r3.common.sortName") },
    { value: "status", label: L("r3.common.sortStatus") },
  ];
  if (projects) sorts.splice(2, 0, { value: "project", label: L("r3.common.sortProject") });
  return (
    <div className="r3-agent-session-toolbar">
      <Input.Search
        allowClear
        size="small"
        value={query}
        placeholder={searchPlaceholder}
        onChange={(event) => onQueryChange(event.target.value)}
      />
      <Select<SessionSort>
        size="small"
        aria-label={L("r3.common.sortBy")}
        value={sort}
        options={sorts}
        onChange={onSortChange}
      />
      {projects && onProjectChange ? (
        <ProjectQuickSelect
          size="small"
          allowClear
          projects={projects}
          value={projectId}
          placeholder={projectPlaceholder || L("r3.agent.allProjects")}
          onChange={onProjectChange}
          onDeleted={(deletedId) => {
            if (deletedId === projectId) onProjectChange("");
          }}
        />
      ) : null}
    </div>
  );
}
