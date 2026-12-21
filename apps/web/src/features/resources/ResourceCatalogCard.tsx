import {
  ApiOutlined,
  BookOutlined,
  ExclamationCircleOutlined,
  ReloadOutlined,
  SettingOutlined,
  ThunderboltOutlined,
} from "@ant-design/icons";
import { Button, Space, Tag, Tooltip, Typography } from "antd";

import { useI18n } from "../../i18n";
import { formatTimestamp } from "../../product/time-format";
import type { WorkspaceId } from "../../product/workspaces";
import type { ResourceCatalogItem, ResourceCatalogKind } from "../../types";
import { healthColor, issueColor, localizeKnown, resourceTagLabel } from "./resource-catalog-display";

const { Paragraph, Text } = Typography;

function metaNumber(item: ResourceCatalogItem, key: string): number | null {
  const value = item.metadata[key];
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function kindIcon(kind: ResourceCatalogKind) {
  if (kind === "mcp_connector") return <ApiOutlined />;
  if (kind === "skill") return <ThunderboltOutlined />;
  return <BookOutlined />;
}

export function ResourceCatalogCard({
  item,
  probing,
  onProbe,
  onOpenWorkspace,
}: {
  item: ResourceCatalogItem;
  probing: boolean;
  onProbe: () => void;
  onOpenWorkspace?: (workspace: WorkspaceId) => void;
}) {
  const { L } = useI18n();
  const summary = item.description || item.capability_summary;
  const sourceLabel = item.source
    ? localizeKnown(L, `v44.resources.source.${item.source}`)
    : L("v44.resources.card.notProvided");
  const statusLabel = item.status
    ? localizeKnown(L, `v44.resources.status.${item.status}`)
    : L("v44.resources.card.notProvided");
  const risk = typeof item.metadata.risk_level === "string" ? item.metadata.risk_level : "";
  const transport = typeof item.metadata.transport === "string" ? item.metadata.transport : "";
  const chunkCount = metaNumber(item, "chunk_count");
  const graphEntities = metaNumber(item, "graph_entities");
  const graphRelations = metaNumber(item, "graph_relations");
  const visibleTools = item.tools.slice(0, 4);
  const hiddenTools = Math.max(0, item.tools.length - visibleTools.length);
  const visibleProjects = item.project_ids.slice(0, 3);
  const hiddenProjects = Math.max(0, item.project_ids.length - visibleProjects.length);
  const formattedUpdated = formatTimestamp(item.last_updated_at);
  const updated = formattedUpdated === "-" ? "" : formattedUpdated;

  return (
    <article className={`v44-resource-card health-${item.health}`} data-resource-kind={item.resource_kind} data-health={item.health}>
      <div className="v44-resource-card-head">
        <div className="v44-resource-card-title">
          <span className="v44-resource-kind-icon">{kindIcon(item.resource_kind)}</span>
          <div>
            <span className="v44-resource-kind">{L(`v44.resources.kind.${item.resource_kind}`)}</span>
            <strong title={item.title}>{item.title || item.resource_id}</strong>
            <Text code>{item.resource_id}</Text>
          </div>
        </div>
        <Tag color={healthColor(item.health)}>{L(`v44.resources.health.${item.health}`)}</Tag>
      </div>

      <Paragraph
        type="secondary"
        className="v44-resource-description"
        title={summary || undefined}
      >
        {summary || L(item.resource_kind === "mcp_connector" ? "v44.resources.card.mcpNoDescription" : "v44.resources.card.noDescription")}
      </Paragraph>

      <div className="v44-resource-meta-grid">
        <div><span>{L("v44.resources.card.version")}</span><strong>{item.version || L("v44.resources.card.notProvided")}</strong></div>
        <div><span>{L("v44.resources.card.source")}</span><strong>{sourceLabel}</strong></div>
        <div><span>{L("v44.resources.card.status")}</span><strong>{statusLabel}</strong></div>
      </div>

      <div className="v44-resource-tag-row">
        {item.resource_kind === "mcp_connector" ? (
          <>
            {transport ? <Tag>{`${L("settings.mcp.transport")}: ${transport.toUpperCase()}`}</Tag> : null}
            {risk ? <Tag color={risk === "high" ? "red" : risk === "medium" ? "gold" : "green"}>{localizeKnown(L, `settings.tools.risk.${risk}`)}</Tag> : null}
          </>
        ) : null}
        {item.resource_kind !== "mcp_connector"
          ? item.tags.slice(0, 5).map((tag) => <Tag key={tag}>{resourceTagLabel(L, tag)}</Tag>)
          : null}
        {item.resource_kind === "knowledge_collection" && chunkCount !== null ? (
          <Tag color={chunkCount > 0 ? "blue" : "default"}>
            {L("v44.resources.card.chunks", { count: chunkCount })}
          </Tag>
        ) : null}
        {item.resource_kind === "knowledge_collection" && graphEntities !== null && graphRelations !== null ? (
          <Tag>{L("v44.resources.card.graph", { entities: graphEntities, relations: graphRelations })}</Tag>
        ) : null}
      </div>

      {item.issue_codes.length ? (
        <div className="v44-resource-issues">
          {item.issue_codes.map((code) => (
            <Tag key={code} color={issueColor(code)} icon={issueColor(code) === "red" ? <ExclamationCircleOutlined /> : undefined}>
              {localizeKnown(L, `v44.resources.issue.${code}`)}
            </Tag>
          ))}
        </div>
      ) : null}

      {item.resource_kind === "mcp_connector" || (item.resource_kind === "skill" && visibleTools.length > 0) ? (
        <div className="v44-resource-tools">
          <span>
            {item.resource_kind === "mcp_connector"
              ? L("v44.resources.card.tools")
              : L("v44.resources.card.capabilityScope")}
          </span>
          {visibleTools.length ? (
            <div className="v44-resource-tag-row">
              {visibleTools.map((tool) => <Tag key={tool} title={tool}>{tool}</Tag>)}
              {hiddenTools ? <Tooltip title={item.tools.slice(4).join(", ")}><Tag>+{hiddenTools}</Tag></Tooltip> : null}
            </div>
          ) : <Text type="secondary">{L("v44.resources.card.noTools")}</Text>}
        </div>
      ) : null}

      <div className="v44-resource-projects">
        <span>{L("v44.resources.card.projects")}</span>
        {item.project_usage_count ? (
          <div className="v44-resource-tag-row">
            {visibleProjects.map((projectId) => <Tag key={projectId} color="blue" title={projectId}>{projectId}</Tag>)}
            {hiddenProjects ? <Tooltip title={item.project_ids.slice(3).join(", ")}><Tag>+{hiddenProjects}</Tag></Tooltip> : null}
          </div>
        ) : <Text type="secondary">{L("v44.resources.card.noProjects")}</Text>}
      </div>

      <div className="v44-resource-card-foot">
        <Text type="secondary">
          {L("v44.resources.card.updated")}: {updated || L("v44.resources.card.notProvided")}
        </Text>
        <Space wrap>
          {item.resource_kind === "mcp_connector" ? (
            <Tooltip title={L("v44.resources.card.probeHint")}>
              <Button size="small" icon={<ReloadOutlined />} loading={probing} onClick={onProbe}>
                {probing ? L("v44.resources.card.probing") : L("v44.resources.card.probe")}
              </Button>
            </Tooltip>
          ) : null}
          {item.resource_kind === "mcp_connector" ? (
            <Button size="small" type="link" icon={<SettingOutlined />} onClick={() => onOpenWorkspace?.("settings")}>
              {L("v44.resources.card.manageMcp")}
            </Button>
          ) : item.resource_kind === "skill" ? (
            <Button size="small" type="link" icon={<SettingOutlined />} onClick={() => onOpenWorkspace?.("skills")}>
              {L("v44.resources.card.manageSkills")}
            </Button>
          ) : (
            <Button size="small" type="link" icon={<SettingOutlined />} onClick={() => onOpenWorkspace?.("knowledge")}>
              {L("v44.resources.card.manageKnowledge")}
            </Button>
          )}
        </Space>
      </div>
    </article>
  );
}
