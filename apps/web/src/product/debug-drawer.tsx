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
  const { locale } = useI18n();
  const L = (zh: string, en: string) => (locale === "zh-CN" ? zh : en);
  const content = useMemo(() => JSON.stringify(value ?? null, null, 2), [value]);

  return (
    <Drawer
      title={title}
      open={open}
      onClose={onClose}
      width={720}
      extra={
        <Space>
          <Button
            onClick={() => {
              void navigator.clipboard.writeText(content);
            }}
          >
            {L("复制 JSON", "Copy JSON")}
          </Button>
        </Space>
      }
    >
      <Typography.Paragraph type="secondary">
        {L("这里保留原始对象，供开发调试、审计和问题定位使用。普通任务视图不会默认展示这些内容。", "Raw objects are kept here for debugging, audit and troubleshooting. Product views do not show them by default.")}
      </Typography.Paragraph>
      <pre className="debug-json-block">{content}</pre>
    </Drawer>
  );
}
