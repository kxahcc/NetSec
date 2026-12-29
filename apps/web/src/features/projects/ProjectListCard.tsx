import { AppstoreOutlined } from "@ant-design/icons";
import { Typography } from "antd";

import { DeleteProjectButton } from "../../components/delete-project-button";
import { Badge } from "../../components/ui";
import { useI18n } from "../../i18n";
import { formatCount } from "../../product/number-format";
import { formatTimestamp } from "../../product/time-format";
import type { ProductView } from "../../types/product-v3";

const { Text } = Typography;

export function ProjectListCard({
  project,
  selected,
  onSelect,
}: {
  project: ProductView;
  selected: boolean;
  onSelect: (projectId: string) => void;
}) {
  const { L } = useI18n();
  const roots = project.config_snapshot.scope_snapshot.allowed_roots;
  return (
    <div className="r3-project-list-card-shell">
      <button
        type="button"
        className={`r3-project-list-card${selected ? " selected" : ""}`}
        aria-pressed={selected}
        onClick={() => onSelect(project.project_id)}
      >
        <span className="r3-project-list-card-head">
          <AppstoreOutlined aria-hidden />
          <strong>{project.title || project.project_id}</strong>
          {selected ? <Badge tone="info">{L("r3.projects.selected")}</Badge> : null}
        </span>
        <span className="r3-project-list-roots">
          {roots.slice(0, 2).join(" · ")}
          {roots.length > 2 ? ` · ${L("r3.context.moreRoots", { count: roots.length - 2 })}` : ""}
        </span>
        <span className="r3-project-list-meta">
          <span>{L("r3.context.version", { version: project.config_snapshot.version })}</span>
          <span>{formatCount(project.run_count)} {L("r3.projects.metricRuns")}</span>
          <span>{formatCount(project.work_session_count)} {L("r3.projects.metricSessions")}</span>
        </span>
        <Text type="secondary" className="r3-meta">{formatTimestamp(project.created_at)}</Text>
      </button>
      <DeleteProjectButton project={project} compact />
    </div>
  );
}
