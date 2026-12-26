import { Alert, Button, Input, Modal, Select, Space, Table, Tag, Typography } from "antd";
import type { TableColumnsType } from "antd";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";

import { api } from "../../api";
import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import { netsecQueryKeys } from "../../product/query-keys";
import type {
  ExternalCliTool,
  OperatorEnvironmentExecutableCandidate,
  OperatorEnvironmentExecutablesResponse,
  OperatorEnvironmentProfile,
} from "../../types";
import { draftToolFromExecutable } from "./external-cli-form";


const { Text } = Typography;


export function OperatorEnvironmentExecutableDiscoveryModal({
  open,
  profiles,
  existingTools,
  onClose,
  onChoose,
}: {
  open: boolean;
  profiles: OperatorEnvironmentProfile[];
  existingTools: ExternalCliTool[];
  onClose: () => void;
  onChoose: (tool: ExternalCliTool) => void;
}) {
  const { L } = useI18n();
  const [profileId, setProfileId] = useState("");
  const [search, setSearch] = useState("");
  const [queryText, setQueryText] = useState("");

  useEffect(() => {
    if (!open) return;
    setProfileId((current) => (
      profiles.some((profile) => profile.profile_id === current)
        ? current
        : profiles[0]?.profile_id || ""
    ));
    setSearch("");
    setQueryText("");
  }, [open, profiles]);

  const query = useQuery({
    queryKey: netsecQueryKeys.global.operatorEnvironmentExecutables(profileId, queryText),
    queryFn: () => (
      api.operatorEnvironmentExecutables(profileId, queryText, 200) as Promise<OperatorEnvironmentExecutablesResponse>
    ),
    enabled: open && Boolean(profileId),
    staleTime: 30_000,
  });

  const candidates = query.data?.candidates || [];

  const choose = (candidate: OperatorEnvironmentExecutableCandidate) => {
    const registeredId = candidate.registered_capability_ids[0] || "";
    const existing = registeredId
      ? existingTools.find((tool) => tool.capability_id === registeredId)
      : undefined;
    const environment = query.data?.environment_profile || profileId;
    onChoose(
      existing
      || draftToolFromExecutable(
        candidate.executable,
        environment,
        L("operatorTools.cli.discover.draftDescription", {
          executable: candidate.executable,
          environment,
        }),
      ),
    );
    onClose();
  };

  const columns: TableColumnsType<OperatorEnvironmentExecutableCandidate> = [
    {
      title: L("operatorTools.cli.discover.columnExecutable"),
      dataIndex: "executable",
      key: "executable",
      render: (value: string) => <Text strong code>{value}</Text>,
    },
    {
      title: L("operatorTools.cli.discover.columnState"),
      key: "state",
      width: 180,
      render: (_, row) => row.registered_capability_ids.length ? (
        <Space orientation="vertical" size={1}>
          <Tag color="success">{L("operatorTools.cli.discover.registered")}</Tag>
          <Text type="secondary" code>{row.registered_capability_ids[0]}</Text>
        </Space>
      ) : <Tag>{L("operatorTools.cli.discover.unregistered")}</Tag>,
    },
    {
      title: L("operatorTools.cli.discover.columnAction"),
      key: "action",
      width: 110,
      fixed: "right",
      render: (_, row) => (
        <Button type="link" size="small" onClick={() => choose(row)}>
          {row.registered_capability_ids.length
            ? L("operatorTools.cli.discover.edit")
            : L("operatorTools.cli.discover.create")}
        </Button>
      ),
    },
  ];

  return (
    <Modal
      open={open}
      width={760}
      title={L("operatorTools.cli.discover.title")}
      footer={null}
      destroyOnHidden
      onCancel={onClose}
    >
      <Space orientation="vertical" size="middle" style={{ width: "100%" }}>
        <Alert
          type="info"
          showIcon
          title={L("operatorTools.cli.discover.hintTitle")}
          description={L("operatorTools.cli.discover.hint")}
        />
        <Space wrap>
          <Select
            aria-label={L("operatorTools.cli.discover.environment")}
            value={profileId || undefined}
            options={profiles.map((profile) => ({
              value: profile.profile_id,
              label: profile.title ? `${profile.title} (${profile.profile_id})` : profile.profile_id,
            }))}
            style={{ width: 270 }}
            onChange={(value) => {
              setProfileId(value);
              setSearch("");
              setQueryText("");
            }}
          />
          <Input.Search
            allowClear
            value={search}
            enterButton={L("operatorTools.cli.discover.searchAction")}
            placeholder={L("operatorTools.cli.discover.searchPlaceholder")}
            style={{ width: 300 }}
            onChange={(event) => {
              setSearch(event.target.value);
              if (!event.target.value) setQueryText("");
            }}
            onSearch={(value) => setQueryText(value.trim())}
          />
          <Button loading={query.isFetching} onClick={() => void query.refetch()}>
            {L("operatorTools.common.refresh")}
          </Button>
        </Space>
        {query.data ? (
          <Text type="secondary">
            {L("operatorTools.cli.discover.summary", {
              count: query.data.executable_count,
              shown: candidates.length,
            })}
          </Text>
        ) : null}
        {query.data?.warnings.length ? (
          <Alert
            type="warning"
            showIcon
            title={L("operatorTools.cli.discover.warnings")}
            description={query.data.warnings.join("\n")}
          />
        ) : null}
        {query.isError ? (
          <Alert
            type="error"
            showIcon
            title={L("operatorTools.cli.discover.loadFailed")}
            description={userFacingErrorMessage(query.error, L)}
          />
        ) : null}
        {query.data?.truncated ? (
          <Alert type="info" showIcon title={L("operatorTools.cli.discover.truncated")} />
        ) : null}
        <Table
          rowKey="executable"
          columns={columns}
          dataSource={candidates}
          loading={query.isLoading}
          size="middle"
          tableLayout="fixed"
          pagination={{ pageSize: 8, showSizeChanger: false, showLessItems: true }}
          scroll={{ x: 560 }}
          locale={{ emptyText: L("operatorTools.cli.discover.empty") }}
        />
      </Space>
    </Modal>
  );
}
