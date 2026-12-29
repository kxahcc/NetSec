import { Input, Select } from "antd";

import { useI18n } from "../../i18n";
import type { ProductView } from "../../types/product-v3";

export type ProjectSort = "recent" | "name" | "runs" | "created";

function activity(project: ProductView): string {
  return String(project.last_run_at || project.created_at || "");
}

export function filterAndSortProjects(
  projects: ProductView[],
  search: string,
  sort: ProjectSort,
): ProductView[] {
  const query = search.trim().toLocaleLowerCase();
  const matched = query
    ? projects.filter((project) => {
      const roots = project.config_snapshot.scope_snapshot.allowed_roots.join(" ");
      return `${project.title} ${project.project_id} ${roots} ${project.config_snapshot.scope_snapshot.objectives}`
        .toLocaleLowerCase()
        .includes(query);
    })
    : projects;
  return [...matched].sort((left, right) => {
    if (sort === "name") {
      return (left.title || left.project_id).localeCompare(right.title || right.project_id);
    }
    if (sort === "runs") {
      return right.run_count - left.run_count || activity(right).localeCompare(activity(left));
    }
    if (sort === "created") return right.created_at.localeCompare(left.created_at);
    return activity(right).localeCompare(activity(left));
  });
}

export function ProjectListTools({
  search,
  onSearchChange,
  sort,
  onSortChange,
}: {
  search: string;
  onSearchChange: (value: string) => void;
  sort: ProjectSort;
  onSortChange: (value: ProjectSort) => void;
}) {
  const { L } = useI18n();
  const options: Array<{ value: ProjectSort; label: string }> = [
    { value: "recent", label: L("r3.common.sortRecent") },
    { value: "name", label: L("r3.common.sortName") },
    { value: "created", label: L("r3.common.sortCreated") },
    { value: "runs", label: L("r3.common.sortRuns") },
  ];
  return (
    <div className="r3-project-list-tools">
      <Input
        allowClear
        value={search}
        onChange={(event) => onSearchChange(event.target.value)}
        placeholder={L("r3.projects.searchPlaceholder")}
        aria-label={L("r3.projects.searchPlaceholder")}
        className="r3-search-input"
      />
      <Select<ProjectSort>
        aria-label={L("r3.common.sortBy")}
        value={sort}
        options={options}
        onChange={onSortChange}
      />
    </div>
  );
}
