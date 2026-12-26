import { DeleteOutlined, EditOutlined, LinkOutlined } from "@ant-design/icons";
import { Button, Popconfirm, Space, Tag, Typography } from "antd";
import type { TableColumnsType } from "antd";

import type {
  OperatorEnvironmentProfile,
  OperatorExternalCliToolsResponse,
} from "../../types";
import type { L10n } from "./settings-types";


const { Text } = Typography;


function effectColor(effect: string): string {
  if (effect === "read_only") return "green";
  if (effect === "external_side_effect") return "orange";
  return "red";
}


export function buildOperatorExternalCliColumns({
  L,
  profiles,
  onActivate,
  onEdit,
  onRemove,
  removing,
}: {
  L: L10n;
  profiles: OperatorEnvironmentProfile[];
  onActivate: (packId: string) => void;
  onEdit: (tool: OperatorExternalCliToolsResponse["tools"][number]["tool"]) => void;
  onRemove: (capabilityId: string) => void;
  removing: boolean;
}): TableColumnsType<OperatorExternalCliToolsResponse["tools"][number]> {
  return [
    {
      title: L("operatorTools.cli.columns.tool"),
      key: "tool",
      width: 170,
      render: (_, row) => (
        <Space orientation="vertical" size={0}>
          <Text strong>{row.tool.title || row.tool.capability_id}</Text>
          <Text type="secondary" code>{row.tool.capability_id}</Text>
          {row.tool.description ? <Text type="secondary" ellipsis={{ tooltip: row.tool.description }}>{row.tool.description}</Text> : null}
        </Space>
      ),
    },
    {
      title: L("operatorTools.cli.columns.packCommand"),
      key: "pack",
      width: 120,
      render: (_, row) => (
        <Space orientation="vertical" size={1}>
          <Tag color="blue">{row.tool.pack_id}</Tag>
          <Text code ellipsis={{ tooltip: row.tool.command.join(" ") }}>{row.tool.command[0]}</Text>
        </Space>
      ),
    },
    {
      title: L("operatorTools.cli.columns.policy"),
      key: "policy",
      width: 150,
      render: (_, row) => (
        <Space wrap size={[4, 4]}>
          <Tag>{L(`operatorTools.cli.invocation.${row.tool.invocation_mode || "typed"}`)}</Tag>
          <Tag color={effectColor(row.tool.effect_class)}>{L(`operatorTools.cli.effect.${row.tool.effect_class}`)}</Tag>
          <Tag>{L(`operatorTools.cli.scope.${row.tool.scope_type}`)}</Tag>
          <Tag color={row.tool.risk === "low" ? "green" : row.tool.risk === "critical" ? "magenta" : "orange"}>
            {L(`operatorTools.cli.risk.${row.tool.risk}`)}
          </Tag>
        </Space>
      ),
    },
    {
      title: L("operatorTools.cli.columns.state"),
      key: "state",
      width: 100,
      render: (_, row) => (
        <Space orientation="vertical" size={1}>
          <Tag color={row.tool.enabled ? "success" : "default"}>
            {row.tool.enabled ? L("operatorTools.cli.enabled") : L("operatorTools.cli.disabled")}
          </Tag>
          <Tag color={row.source === "operator" ? "processing" : "default"}>
            {L(`operatorTools.cli.source.${row.source === "operator" ? "operator" : "committed"}`)}
          </Tag>
          <Tag color={profiles.some((profile) => profile.allowed_packs.includes(row.tool.pack_id)) ? "blue" : "warning"}>
            {L("operatorTools.cli.environmentCoverage", {
              count: profiles.filter((profile) => profile.allowed_packs.includes(row.tool.pack_id)).length,
            })}
          </Tag>
        </Space>
      ),
    },
    {
      title: L("operatorTools.cli.columns.actions"),
      key: "actions",
      width: 80,
      fixed: "right",
      render: (_, row) => (
        <Space size={4}>
          <Button
            aria-label={L("operatorTools.cli.activation.action")}
            icon={<LinkOutlined />}
            size="small"
            onClick={() => onActivate(row.tool.pack_id)}
          />
          <Button aria-label={L("operatorTools.common.edit")} icon={<EditOutlined />} size="small" onClick={() => onEdit(row.tool)} />
          {row.source === "operator" ? (
            <Popconfirm title={L("operatorTools.common.deleteConfirm")} onConfirm={() => onRemove(row.tool.capability_id)}>
              <Button aria-label={L("operatorTools.common.delete")} danger icon={<DeleteOutlined />} size="small" loading={removing} />
            </Popconfirm>
          ) : null}
        </Space>
      ),
    },
  ];
}
