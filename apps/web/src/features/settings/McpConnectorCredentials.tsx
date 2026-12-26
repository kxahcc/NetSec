import { Button, Input, Space, Tag, Typography } from "antd";
import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";

import { api } from "../../api";
import { credentialKeyLabel } from "./credential-labels";
import type { SettingsPageProps } from "./settings-types";

export function McpConnectorCredentials({
  t,
  L,
  connector,
  runAction,
}: {
  t: SettingsPageProps["t"];
  L: SettingsPageProps["L"];
  connector: SettingsPageProps["mcpConnectors"][number] | null;
  runAction: SettingsPageProps["runAction"];
}) {
  const queryClient = useQueryClient();
  const [draft, setDraft] = useState<Record<string, string>>({});
  const rows = connector?.credentials || [];
  if (!connector || !rows.length) return null;

  const save = (name: string) =>
    runAction(async () => {
      const value = String(draft[name] || "").trim();
      if (!value) return;
      await api.upsertSecret(name, value);
      setDraft((current) => ({ ...current, [name]: "" }));
      await queryClient.invalidateQueries();
    }, t("settings.mcp.credentialSaveFailed"));

  return (
    <div className="credential-providers mcp-connector-credentials">
      <Typography.Text strong>{t("settings.mcp.credentialsTitle")}</Typography.Text>
      <Typography.Paragraph type="secondary" style={{ fontSize: 12, margin: "6px 0 8px" }}>
        {t("settings.mcp.credentialsHint")}
      </Typography.Paragraph>
      <Space orientation="vertical" size={8} style={{ width: "100%" }}>
        {rows.map((row) => {
          const name = String(row.name || "");
          return (
            <Space.Compact key={name} style={{ width: "100%" }}>
              <Input
                style={{ width: 210 }}
                disabled
                value={`${credentialKeyLabel(L, name)}${row.required ? "" : ` (${t("settings.mcp.credentialOptional")})`}`}
                title={name}
              />
              <Input.Password
                value={draft[name] || ""}
                placeholder={row.configured
                  ? t("settings.mcp.credentialConfigured")
                  : t("settings.mcp.credentialMissing")}
                onChange={(event) => setDraft({ ...draft, [name]: event.target.value })}
              />
              <Button
                type="primary"
                disabled={!String(draft[name] || "").trim()}
                onClick={() => save(name)}
              >
                {t("settings.mcp.credentialSave")}
              </Button>
              <Tag color={row.configured ? "success" : "warning"} style={{ alignSelf: "center", marginInlineEnd: 0 }}>
                {row.configured
                  ? t("settings.mcp.credentialConfigured")
                  : t("settings.mcp.credentialMissing")}
              </Tag>
            </Space.Compact>
          );
        })}
      </Space>
    </div>
  );
}
