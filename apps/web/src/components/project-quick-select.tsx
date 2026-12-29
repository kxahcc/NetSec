import { Select, Typography } from "antd";
import { useMemo, useState } from "react";

import { useI18n } from "../i18n";
import type { ProductView } from "../types/product-v3";
import { DeleteProjectButton } from "./delete-project-button";

const { Text } = Typography;

type ProjectSort = "recent" | "name" | "runs" | "created";

function activity(project: ProductView): string {
  return String(project.last_run_at || project.created_at || "");
}

function sortProjects(projects: ProductView[], sort: ProjectSort): ProductView[] {
  return [...projects].sort((left, right) => {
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

export function ProjectQuickSelect({
  projects,
  value,
  onChange,
  placeholder,
  ariaLabel,
  loading = false,
  allowClear = false,
  size = "middle",
  className = "",
  onDeleted,
}: {
  projects: ProductView[];
  value?: string;
  onChange: (projectId: string) => void;
  placeholder: string;
  ariaLabel?: string;
  loading?: boolean;
  allowClear?: boolean;
  size?: "small" | "middle" | "large";
  className?: string;
  onDeleted?: (projectId: string) => void;
}) {
  const { L } = useI18n();
  const [sort, setSort] = useState<ProjectSort>("recent");
  const [open, setOpen] = useState(false);
  const sorted = useMemo(() => sortProjects(projects, sort), [projects, sort]);
  const options = sorted.map((project) => ({
    value: project.project_id,
    label: `${project.title || project.project_id} · ${project.project_id}`,
  }));
  const sortOptions: Array<{ value: ProjectSort; label: string }> = [
    { value: "recent", label: L("r3.common.sortRecent") },
    { value: "name", label: L("r3.common.sortName") },
    { value: "runs", label: L("r3.common.sortRuns") },
    { value: "created", label: L("r3.common.sortCreated") },
  ];

  return (
    <Select<string>
      key={sort}
      open={open}
      onOpenChange={setOpen}
      aria-label={ariaLabel || placeholder}
      className={`r3-project-quick-select ${className}`.trim()}
      value={value || undefined}
      placeholder={placeholder}
      loading={loading}
      allowClear={allowClear}
      size={size}
      showSearch
      popupMatchSelectWidth={420}
      filterOption={(input, option) => {
        const project = projects.find((item) => item.project_id === option?.value);
        if (!project) return false;
        const roots = project.config_snapshot.scope_snapshot.allowed_roots.join(" ");
        return `${project.title} ${project.project_id} ${roots}`
          .toLocaleLowerCase()
          .includes(input.trim().toLocaleLowerCase());
      }}
      options={options}
      onChange={(next) => {
        setOpen(false);
        onChange(next || "");
      }}
      popupRender={(menu) => (
        <div className="r3-project-select-popup">
          <div className="r3-project-select-sort" onMouseDown={(event) => event.stopPropagation()}>
            <Text type="secondary">{L("r3.common.sortBy")}</Text>
            <Select<ProjectSort>
              size="small"
              variant="borderless"
              value={sort}
              options={sortOptions}
              onChange={setSort}
            />
          </div>
          {menu}
        </div>
      )}
      optionRender={(option) => {
        const project = projects.find((item) => item.project_id === option.value);
        if (!project) return option.label;
        const title = project.title || project.project_id;
        return (
          <div className="r3-project-select-option">
            <div>
              <strong>{title}</strong>
              <span>
                {project.config_snapshot.scope_snapshot.allowed_roots[0] || project.project_id}
                {" · "}{project.run_count} {L("r3.projects.metricRuns")}
                {" · "}{project.work_session_count} {L("r3.projects.metricSessions")}
              </span>
            </div>
            <DeleteProjectButton
              project={project}
              compact
              onDeleted={(projectId) => {
                setOpen(false);
                onDeleted?.(projectId);
                if (value === projectId) onChange("");
              }}
            />
          </div>
        );
      }}
    />
  );
}
