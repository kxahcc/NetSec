import { Button, Space, Tag, Typography } from "antd";
import type { TableColumnsType } from "antd";

import type { OperatorEnvironmentExecutableCandidate } from "../../types";
import type { L10n } from "./settings-types";


const { Text } = Typography;


export function buildEnvironmentExecutableColumns({
  L,
  onChoose,
}: {
  L: L10n;
  onChoose: (candidate: OperatorEnvironmentExecutableCandidate) => void;
}): TableColumnsType<OperatorEnvironmentExecutableCandidate> {
  return [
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
        <Button type="link" size="small" onClick={() => onChoose(row)}>
          {row.registered_capability_ids.length
            ? L("operatorTools.cli.discover.edit")
            : L("operatorTools.cli.discover.create")}
        </Button>
      ),
    },
  ];
}
