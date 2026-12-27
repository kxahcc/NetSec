import { Alert, Collapse, Space, Tag, Typography } from "antd";

import { useI18n } from "../i18n";
import { formatCount } from "../product/number-format";
import { formatTimestamp } from "../product/time-format";
import type { RuntimeV3WorkspaceSync } from "../types";

const { Text } = Typography;

const PATH_GROUP_LIMIT = 40;

function pathGroups(sync: RuntimeV3WorkspaceSync): Array<{
  key: string;
  paths: string[];
}> {
  return [
    { key: "added", paths: sync.added_paths },
    { key: "modified", paths: sync.modified_paths },
    { key: "deleted", paths: sync.deleted_paths },
    { key: "conflicts", paths: sync.conflict_paths },
  ].filter((group) => group.paths.length);
}

export function RuntimeV3WorkspaceSyncPanel({
  sync,
}: {
  sync: RuntimeV3WorkspaceSync | null | undefined;
}) {
  const { L } = useI18n();
  if (!sync) return null;
  const failed = sync.status === "failed";
  const groups = pathGroups(sync);
  return (
    <section className="runtime-v3-workspace-sync">
      <Alert
        type={failed ? "error" : "success"}
        showIcon
        title={L(failed
          ? "runtimeV3.workspaceSync.failed"
          : "runtimeV3.workspaceSync.synced")}
        description={failed && sync.error ? sync.error : undefined}
      />
      <div className="runtime-v3-workspace-sync-meta">
        <Space wrap size={[6, 6]}>
          <Tag color={failed ? "error" : "success"}>
            {L(failed
              ? "runtimeV3.workspaceSync.failedTag"
              : "runtimeV3.workspaceSync.syncedTag")}
          </Tag>
          <Tag>{L(`runtimeV3.workspaceSync.mode.${sync.sync_mode}`)}</Tag>
          <Tag>{L("runtimeV3.workspaceSync.revision", { revision: sync.revision })}</Tag>
          {sync.verified ? <Tag color="blue">{L("runtimeV3.workspaceSync.verified")}</Tag> : null}
          {sync.conflict_backup_available ? (
            <Tag color="warning">{L("runtimeV3.workspaceSync.backupAvailable")}</Tag>
          ) : null}
        </Space>
        <Text type="secondary">
          {L("runtimeV3.workspaceSync.counts", {
            added: formatCount(sync.added),
            modified: formatCount(sync.modified),
            deleted: formatCount(sync.deleted),
            conflicts: formatCount(sync.conflicts),
          })}
          {sync.last_synced_at ? ` · ${formatTimestamp(sync.last_synced_at)}` : ""}
        </Text>
      </div>
      {groups.length ? (
        <Collapse
          ghost
          items={groups.map((group) => ({
            key: group.key,
            label: (
              <Space size={6}>
                <Text strong>{L(`runtimeV3.workspaceSync.group.${group.key}`)}</Text>
                <Tag>{formatCount(group.paths.length)}</Tag>
              </Space>
            ),
            children: (
              <div className="runtime-v3-workspace-sync-paths">
                {group.paths.slice(0, PATH_GROUP_LIMIT).map((path) => (
                  <Text code key={`${group.key}:${path}`}>{path}</Text>
                ))}
                {group.paths.length > PATH_GROUP_LIMIT ? (
                  <Text type="secondary">
                    {L("runtimeV3.workspaceSync.morePaths", {
                      count: group.paths.length - PATH_GROUP_LIMIT,
                    })}
                  </Text>
                ) : null}
              </div>
            ),
          }))}
        />
      ) : null}
    </section>
  );
}
