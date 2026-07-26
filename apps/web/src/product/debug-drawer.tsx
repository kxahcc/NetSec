import { Button, Drawer, Space, Typography } from "antd";
import { useMemo } from "react";

import { useI18n } from "../i18n";

export function DebugDrawer({
  title,
  open,
  value,
  onClose,
}: {
  title: string;
  open: boolean;
  value: unknown;
  onClose: () => void;
}) {
  const { locale, L } = useI18n();
  const content = useMemo(() => JSON.stringify(value ?? null, null, 2), [value]);

  return (
    <Drawer
      title={title}
      open={open}
      onClose={onClose}
      size={720}
      extra={
        <Space>
          <Button
            onClick={() => {
              void navigator.clipboard.writeText(content);
            }}
          >
            {L("generated.copyJson")}
          </Button>
        </Space>
      }
    >
      <Typography.Paragraph type="secondary">
        {L("generated.rawObjectsAreKeptHereForDebuggingAuditAndTroubleshootingProductViews")}
      </Typography.Paragraph>
      <pre className="debug-json-block">{content}</pre>
    </Drawer>
  );
}
