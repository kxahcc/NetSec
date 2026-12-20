import { Alert, Empty, Skeleton, Space, Tag, Typography } from "antd";

import { useI18n } from "../i18n";
import {
  useProjectResourceBindings,
  type ProjectResourceCategory,
} from "../product/use-project-resource-bindings";

const { Text } = Typography;

export function ProjectResourceBindingPanel({
  category,
  resourceIds,
}: {
  category: ProjectResourceCategory;
  resourceIds?: string[];
}) {
  const { L } = useI18n();
  const bindings = useProjectResourceBindings(category);
  const known = resourceIds ? new Set(resourceIds) : null;
  const rows = bindings.rows.map((row) => ({
    ...row,
    enabledIds: known ? row.enabledIds.filter((id) => known.has(id)) : row.enabledIds,
  }));

  return (
    <section className="panel span-12 r4-resource-binding-panel">
      <div className="runtime-v3-section-head-row">
        <div>
          <p className="eyebrow">{L("r4.resources.projectBindingTitle")}</p>
          <h2>{L("r4.resources.projectBindingTitle")}</h2>
        </div>
        <Text type="secondary">{L("r4.resources.projectBindingHint")}</Text>
      </div>
      {bindings.error ? (
        <Alert type="error" showIcon message={L("r4.resources.loadFailed")} description={bindings.error.message} />
      ) : bindings.loading ? (
        <Skeleton active paragraph={{ rows: 3 }} />
      ) : rows.length ? (
        <div className="r4-binding-grid">
          {rows.map((row) => (
            <article className="r4-binding-card" key={row.projectId}>
              <div className="r4-binding-card-head">
                <Text strong>{row.title}</Text>
                <Tag>{L(`r4.resources.mode.${row.mode}`)}</Tag>
              </div>
              <Text type="secondary">{L("r4.resources.usageCount", { count: row.enabledIds.length })}</Text>
              <Space wrap size={[4, 4]}>
                {row.enabledIds.length ? (
                  <>
                    {row.enabledIds.slice(0, 8).map((id) => <Tag key={id}>{id}</Tag>)}
                    {row.enabledIds.length > 8 ? <Tag>+{row.enabledIds.length - 8}</Tag> : null}
                  </>
                ) : (
                  <Text type="secondary">{L("r4.resources.noEnabled")}</Text>
                )}
              </Space>
            </article>
          ))}
        </div>
      ) : (
        <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("r4.resources.noProjects")} />
      )}
    </section>
  );
}
