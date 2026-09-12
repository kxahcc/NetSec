import { Button, Input, Space, Switch, Tag, Tooltip, Typography } from "antd";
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
  state: "ready" | "degraded" | "blocked" | "disabled" | "unverified";
  configured: boolean;
  keys: ProviderKey[];
  local?: boolean;
  enabled?: boolean;
};
type CheckResult = { status: string; detail: string; checked_at: string };

const STATE_TONE: Record<string, string> = {
  ready: "green",
  degraded: "orange",
  blocked: "red",
  // A disabled local tool (Burp by default) is not a missing credential and
  // must not be painted as one.
  disabled: "default",
  unverified: "gold",
};

const STATE_LABEL_KEY: Record<string, string> = {
  ready: "settings.mcp.providerReady",
  degraded: "settings.mcp.providerDegraded",
  blocked: "settings.mcp.providerBlocked",
  disabled: "settings.mcp.providerDisabled",
  unverified: "settings.mcp.providerUnverified",
};

// "exists" and "works" are different facts: a configured-but-rejected key is a
// failure, an undeclared probe is unknown, and a missing key is neither.
const CHECK_TONE: Record<string, string> = {
  ok: "green",
  usable: "green",
  failed: "red",
  no_key: "orange",
  unknown: "default",
  disabled: "default",
};

const CHECK_LABEL_KEY: Record<string, string> = {
  ok: "settings.mcp.checkStatusOk",
  usable: "settings.mcp.checkStatusUsable",
  failed: "settings.mcp.checkStatusFailed",
  no_key: "settings.mcp.checkStatusNoKey",
  unknown: "settings.mcp.checkStatusUnknown",
  disabled: "settings.mcp.checkStatusDisabled",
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
  L,
  runAction,
}: {
  t: SettingsPageProps["t"];
  L: SettingsPageProps["L"];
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
  const usableCount = providers.filter(
    (provider) => provider.state === "ready" || provider.state === "degraded",
  ).length;
  const missingKeyCount = providers.filter((provider) => provider.state === "blocked").length;
  const disabledCount = providers.filter((provider) => provider.state === "disabled").length;

  return (
    <section className="credential-providers">
      <Typography.Text strong>{t("settings.mcp.providersTitle")}</Typography.Text>
      <div className="settings-mini-metrics" style={{ marginTop: 6 }}>
        <span>
          {L("settings.mcp.providersSummary", {
            usable: usableCount,
            total: providers.length,
          })}
        </span>
        <span>{L("settings.mcp.providersMissing", { count: missingKeyCount })}</span>
        {disabledCount ? (
          <span>{L("settings.mcp.providersDisabled", { count: disabledCount })}</span>
        ) : null}
      </div>
      <Typography.Paragraph type="secondary" style={{ fontSize: 12, marginBottom: 8 }}>
        {t("settings.mcp.providersHint")}
      </Typography.Paragraph>
      <Space orientation="vertical" size={8} style={{ width: "100%" }}>
        {providers.map((provider) => (
          <div key={provider.provider_id} className="credential-provider-row">
            <div className="connector-credential-head">
              <Typography.Text strong>{provider.label}</Typography.Text>
              <Tag color={STATE_TONE[provider.state] || "default"}>
                {t(STATE_LABEL_KEY[provider.state] || "settings.mcp.providerUnverified")}
              </Tag>
              {provider.local ? (
                // A local service (ZAP / Metasploit / Burp) must be switched on
                // as well as configured; the switch writes the operator's
                // choice and pushes it into the adapter's environment straight
                // away, so no file edit and no restart are needed.
                <Tooltip
                  title={
                    provider.enabled
                      ? t("settings.mcp.localIntegrationDisableHint")
                      : t("settings.mcp.localIntegrationEnableHint")
                  }
                >
                  <Switch
                    size="small"
                    aria-label={t("settings.mcp.localIntegrationToggle")}
                    checked={Boolean(provider.enabled)}
                    loading={busy === `${provider.provider_id}:enable`}
                    onChange={(checked) =>
                      runAction(async () => {
                        setBusy(`${provider.provider_id}:enable`);
                        try {
                          await api.updateCredentialProviderSettings(provider.provider_id, {
                            enabled: checked,
                          });
                          await providersQuery.refetch();
                        } finally {
                          setBusy("");
                        }
                      }, t("settings.mcp.providerCheckFailed"))
                    }
                  />
                </Tooltip>
              ) : null}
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
                  <Tag key={kind} color={CHECK_TONE[result.status] || "default"}>
                    {label}: {t(CHECK_LABEL_KEY[result.status] || "settings.mcp.checkStatusUnknown")}
                    {result.detail ? ` · ${result.detail.slice(0, 80)}` : ""}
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
