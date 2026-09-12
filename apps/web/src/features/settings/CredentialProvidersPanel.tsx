import { Button, Input, Space, Tag, Typography } from "antd";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { api } from "../../api";
import { Empty } from "../../components/ui";
import type { SettingsPageProps } from "./settings-types";

type ProviderKey = { name: string; configured: boolean; required: boolean };
type ProviderRow = {
  provider_id: string;
  label: string;
  purpose: string;
  source_url: string;
  state: "ready" | "degraded" | "blocked";
  configured: boolean;
  keys: ProviderKey[];
};
type CheckResult = { status: string; detail: string; checked_at: string };

const STATE_TONE: Record<string, string> = {
  ready: "green",
  degraded: "orange",
  blocked: "red",
};

/**
 * The service list an operator actually configures.

 * A credential belongs to a *service* (NVD, Shodan, GitHub, ...), not to one
 * MCP server: the same Shodan key serves tools in two different connectors.
 * Each row shows the service state derived from its keys, lets the operator
 * save a key inline, and offers the two separate checks - reachable (does the
 * service answer) and usable (does the key work) - like the model provider
 * page does.
 */
export function CredentialProvidersPanel({
  t,
  runAction,
}: {
  t: SettingsPageProps["t"];
  runAction: SettingsPageProps["runAction"];
}) {
  const providersQuery = useQuery({ queryKey: ["governance", "credential-providers"], queryFn: api.credentialProviders });
  const [draft, setDraft] = useState<Record<string, string>>({});
  const [checks, setChecks] = useState<Record<string, CheckResult>>({});
  const [busy, setBusy] = useState("");
  const providers = ((providersQuery.data as { providers?: ProviderRow[] } | undefined)?.providers) || [];

  const runCheck = (providerId: string, kind: "reachable" | "usable") =>
    runAction(async () => {
      setBusy(`${providerId}:${kind}`);
      try {
        const result = (await api.checkCredentialProvider(providerId, kind)) as CheckResult;
        setChecks({ ...checks, [`${providerId}:${kind}`]: result });
      } finally {
        setBusy("");
      }
    }, t("settings.mcp.providerCheckFailed"));

  if (!providers.length) {
    return <Empty>{t("settings.mcp.providersEmpty")}</Empty>;
  }

  return (
    <section className="credential-providers">
      <Typography.Text strong>{t("settings.mcp.providersTitle")}</Typography.Text>
      <Typography.Paragraph type="secondary" style={{ fontSize: 12, marginBottom: 8 }}>
        {t("settings.mcp.providersHint")}
      </Typography.Paragraph>
      <Space orientation="vertical" size={8} style={{ width: "100%" }}>
        {providers.map((provider) => (
          <div key={provider.provider_id} className="credential-provider-row">
            <div className="connector-credential-head">
              <Typography.Text strong>{provider.label}</Typography.Text>
              <Tag color={STATE_TONE[provider.state] || "default"}>
                {provider.state === "ready"
                  ? t("settings.mcp.providerReady")
                  : provider.state === "degraded"
                    ? t("settings.mcp.providerDegraded")
                    : t("settings.mcp.providerBlocked")}
              </Tag>
              {provider.source_url ? (
                <Typography.Link href={provider.source_url} target="_blank" rel="noreferrer">
                  {t("settings.mcp.credentialSource")}
                </Typography.Link>
              ) : null}
            </div>
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {provider.purpose}
            </Typography.Text>
            {provider.keys.map((key) => (
              <Space.Compact key={key.name} style={{ width: "100%", marginTop: 4 }}>
                <Input
                  style={{ width: 190 }}
                  disabled
                  value={`${key.name}${key.required ? "" : ` (${t("settings.mcp.credentialOptional")})`}`}
                />
                <Input.Password
                  value={draft[key.name] || ""}
                  placeholder={key.configured ? t("settings.mcp.credentialConfigured") : t("settings.mcp.credentialMissing")}
                  onChange={(event) => setDraft({ ...draft, [key.name]: event.target.value })}
                />
                <Button
                  type="primary"
                  disabled={!String(draft[key.name] || "").trim()}
                  loading={busy === `save:${key.name}`}
                  onClick={() =>
                    runAction(async () => {
                      setBusy(`save:${key.name}`);
                      try {
                        await api.upsertSecret(key.name, draft[key.name]);
                        setDraft({ ...draft, [key.name]: "" });
                        await providersQuery.refetch();
                      } finally {
                        setBusy("");
                      }
                    }, t("settings.mcp.credentialSaveFailed"))
                  }
                >
                  {t("settings.mcp.credentialSave")}
                </Button>
              </Space.Compact>
            ))}
            <Space size={6} wrap style={{ marginTop: 6 }}>
              <Button size="small" loading={busy === `${provider.provider_id}:reachable`} onClick={() => runCheck(provider.provider_id, "reachable")}>
                {t("settings.mcp.checkReachable")}
              </Button>
              <Button size="small" loading={busy === `${provider.provider_id}:usable`} onClick={() => runCheck(provider.provider_id, "usable")}>
                {t("settings.mcp.checkUsable")}
              </Button>
              {["reachable", "usable"].map((kind) => {
                const result = checks[`${provider.provider_id}:${kind}`];
                if (!result) return null;
                const label = kind === "reachable" ? t("settings.mcp.checkReachable") : t("settings.mcp.checkUsable");
                return (
                  <Tag key={kind} color={result.status === "ok" || result.status === "usable" ? "green" : result.status === "unknown" ? "default" : "red"}>
                    {label}: {result.status} {result.detail ? `· ${result.detail.slice(0, 60)}` : ""}
                  </Tag>
                );
              })}
            </Space>
          </div>
        ))}
      </Space>
    </section>
  );
}
