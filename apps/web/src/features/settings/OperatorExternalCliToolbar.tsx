import { PlusOutlined, ReloadOutlined, SearchOutlined, UploadOutlined } from "@ant-design/icons";
import { Button, Space } from "antd";

import { useI18n } from "../../i18n";


export function OperatorExternalCliToolbar({
  refreshing,
  onRefresh,
  onDiscover,
  onImport,
  onAdd,
}: {
  refreshing: boolean;
  onRefresh: () => void;
  onDiscover: () => void;
  onImport: () => void;
  onAdd: () => void;
}) {
  const { L } = useI18n();
  return (
    <Space wrap>
      <Button icon={<ReloadOutlined />} loading={refreshing} onClick={onRefresh}>
        {L("operatorTools.common.refresh")}
      </Button>
      <Button icon={<SearchOutlined />} onClick={onDiscover}>
        {L("operatorTools.cli.discover.action")}
      </Button>
      <Button icon={<UploadOutlined />} onClick={onImport}>
        {L("operatorTools.cli.importAction")}
      </Button>
      <Button type="primary" icon={<PlusOutlined />} onClick={onAdd}>
        {L("operatorTools.cli.add")}
      </Button>
    </Space>
  );
}
