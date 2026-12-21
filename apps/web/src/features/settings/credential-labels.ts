import type { Localizer } from "../../i18n";

const CREDENTIAL_LABEL_KEYS: Record<string, string> = {
  NVD_API_KEY: "settings.mcp.credentialName.nvdApiKey",
  GITHUB_TOKEN: "settings.mcp.credentialName.githubToken",
  SHODAN_API_KEY: "settings.mcp.credentialName.shodanApiKey",
  VT_API_KEY: "settings.mcp.credentialName.virusTotalApiKey",
  ST_API_KEY: "settings.mcp.credentialName.securityTrailsApiKey",
  CENSYS_API_ID: "settings.mcp.credentialName.censysApiId",
  CENSYS_API_SECRET: "settings.mcp.credentialName.censysApiSecret",
  VULNCHECK_API_KEY: "settings.mcp.credentialName.vulnCheckApiKey",
  VULNERS_API_KEY: "settings.mcp.credentialName.vulnersApiKey",
  ATTACKERKB_API_KEY: "settings.mcp.credentialName.attackerKbApiKey",
};

export function credentialKeyLabel(L: Localizer, name: string | null | undefined): string {
  const raw = String(name || "").trim();
  if (!raw) return "";
  const key = CREDENTIAL_LABEL_KEYS[raw.toUpperCase()];
  return key ? L(key) : raw;
}
