import type { Localizer } from "../../i18n";
import type { RoleModelProviderStatus } from "../../types";

import {
  MODEL_AGENT_ROLES,
  MODEL_AGENT_ROLE_LABELS,
} from "../../product/model-agent-roles";
import { providerLabel } from "../../product/model-route";
import { SETTINGS_ACTION_LABELS } from "./settings-action-codes";

export type ProductProviderPreset = {
  provider: string;
  label: string;
  region: string;
  backend: string;
  defaultModel: string;
  modelOptions: string[];
  defaultBaseUrl: string;
  defaultApiPath: string;
  defaultAuthEnv: string;
  descriptionKey: string;
};

export type ApiProviderPreset = {
  provider: string;
  family?: string | null;
  backend?: string | null;
  default_base_url?: string | null;
  default_api_path?: string | null;
  default_auth_env?: string | null;
};

export { MODEL_AGENT_ROLES };

export const PRODUCT_PROVIDER_PRESETS: ProductProviderPreset[] = [
  {
    provider: "deepseek_official",
    label: providerLabel("deepseek_official"),
    region: "CN",
    backend: "litellm",
    defaultModel: "deepseek-flash",
    modelOptions: ["deepseek-flash"],
    defaultBaseUrl: "https://api.deepseek.com",
    defaultApiPath: "/chat/completions",
    defaultAuthEnv: "DEEPSEEK_API_KEY",
    descriptionKey: "settings.provider.deepseek_official.description",
  },
  {
    provider: "openai",
    label: providerLabel("openai"),
    region: "Global",
    backend: "litellm",
    defaultModel: "gpt-5.6-terra",
    modelOptions: ["gpt-5.6-sol", "gpt-5.6-terra", "gpt-5.6-luna", "gpt-5.5", "gpt-5.4", "gpt-5.4-mini", "gpt-5.4-nano"],
    defaultBaseUrl: "https://api.openai.com/v1",
    defaultApiPath: "/chat/completions",
    defaultAuthEnv: "OPENAI_API_KEY",
    descriptionKey: "settings.provider.openai.description",
  },
  {
    provider: "anthropic",
    label: providerLabel("anthropic"),
    region: "Global",
    backend: "litellm",
    defaultModel: "claude-sonnet-5",
    modelOptions: ["claude-fable-5", "claude-opus-5", "claude-sonnet-5", "claude-haiku-4.5"],
    defaultBaseUrl: "",
    defaultApiPath: "",
    defaultAuthEnv: "ANTHROPIC_API_KEY",
    descriptionKey: "settings.provider.anthropic.description",
  },
  {
    provider: "gemini",
    label: providerLabel("gemini"),
    region: "Global",
    backend: "litellm",
    defaultModel: "gemini-3.6-flash",
    modelOptions: ["gemini-3.6-flash", "gemini-3.5-flash", "gemini-3.5-flash-lite", "gemini-3.1-pro", "gemini-3.1-flash-lite"],
    defaultBaseUrl: "",
    defaultApiPath: "",
    defaultAuthEnv: "GEMINI_API_KEY",
    descriptionKey: "settings.provider.gemini.description",
  },
  {
    provider: "dashscope",
    label: providerLabel("dashscope"),
    region: "CN",
    backend: "litellm",
    defaultModel: "qwen3-max",
    modelOptions: ["qwen3-max", "qwen-plus", "qwen-max", "qwen-turbo", "qwen-long"],
    defaultBaseUrl: "https://dashscope.aliyuncs.com/compatible-mode/v1",
    defaultApiPath: "/chat/completions",
    defaultAuthEnv: "DASHSCOPE_API_KEY",
    descriptionKey: "settings.provider.dashscope.description",
  },
  {
    provider: "moonshot",
    label: providerLabel("moonshot"),
    region: "CN",
    backend: "litellm",
    defaultModel: "kimi-k2",
    modelOptions: ["kimi-k2", "moonshot-v1-8k", "moonshot-v1-32k", "moonshot-v1-128k"],
    defaultBaseUrl: "https://api.moonshot.cn/v1",
    defaultApiPath: "/chat/completions",
    defaultAuthEnv: "MOONSHOT_API_KEY",
    descriptionKey: "settings.provider.moonshot.description",
  },
  {
    provider: "zhipu",
    label: providerLabel("zhipu"),
    region: "CN",
    backend: "litellm",
    defaultModel: "glm-4.7",
    modelOptions: ["glm-4.7", "glm-4-plus", "glm-4-air", "glm-4-flash"],
    defaultBaseUrl: "https://open.bigmodel.cn/api/paas/v4",
    defaultApiPath: "/chat/completions",
    defaultAuthEnv: "ZHIPUAI_API_KEY",
    descriptionKey: "settings.provider.zhipu.description",
  },
  {
    provider: "doubao",
    label: providerLabel("doubao"),
    region: "CN",
    backend: "litellm",
    defaultModel: "doubao-pro-32k",
    modelOptions: ["doubao-pro-32k", "doubao-lite-32k", "doubao-seed-1.6"],
    defaultBaseUrl: "https://ark.cn-beijing.volces.com/api/v3",
    defaultApiPath: "/chat/completions",
    defaultAuthEnv: "ARK_API_KEY",
    descriptionKey: "settings.provider.doubao.description",
  },
  {
    provider: "openrouter",
    label: providerLabel("openrouter"),
    region: "Global",
    backend: "litellm",
    defaultModel: "openrouter/auto",
    modelOptions: ["openrouter/auto", "anthropic/claude-sonnet-5", "openai/gpt-5.6-terra", "google/gemini-3.6-flash"],
    defaultBaseUrl: "https://openrouter.ai/api/v1",
    defaultApiPath: "/chat/completions",
    defaultAuthEnv: "OPENROUTER_API_KEY",
    descriptionKey: "settings.provider.openrouter.description",
  },
  {
    provider: "siliconflow",
    label: providerLabel("siliconflow"),
    region: "CN",
    backend: "litellm",
    defaultModel: "deepseek-ai/DeepSeek-V3",
    modelOptions: ["deepseek-ai/DeepSeek-V3", "deepseek-ai/DeepSeek-R1", "Qwen/Qwen2.5-72B-Instruct"],
    defaultBaseUrl: "https://api.siliconflow.cn/v1",
    defaultApiPath: "/chat/completions",
    defaultAuthEnv: "SILICONFLOW_API_KEY",
    descriptionKey: "settings.provider.siliconflow.description",
  },
  {
    provider: "groq",
    label: providerLabel("groq"),
    region: "Global",
    backend: "litellm",
    defaultModel: "llama-3.3-70b-versatile",
    modelOptions: ["llama-3.3-70b-versatile", "llama-3.1-8b-instant", "mixtral-8x7b-32768"],
    defaultBaseUrl: "",
    defaultApiPath: "",
    defaultAuthEnv: "GROQ_API_KEY",
    descriptionKey: "settings.provider.groq.description",
  },
  {
    provider: "mistral",
    label: providerLabel("mistral"),
    region: "Global",
    backend: "litellm",
    defaultModel: "mistral-large-latest",
    modelOptions: ["mistral-large-latest", "mistral-small-latest", "codestral-latest"],
    defaultBaseUrl: "",
    defaultApiPath: "",
    defaultAuthEnv: "MISTRAL_API_KEY",
    descriptionKey: "settings.provider.mistral.description",
  },
  {
    provider: "xai",
    label: providerLabel("xai"),
    region: "Global",
    backend: "litellm",
    defaultModel: "grok-4",
    modelOptions: ["grok-4"],
    defaultBaseUrl: "",
    defaultApiPath: "",
    defaultAuthEnv: "XAI_API_KEY",
    descriptionKey: "settings.provider.xai.description",
  },
  {
    provider: "perplexity",
    label: providerLabel("perplexity"),
    region: "Global",
    backend: "litellm",
    defaultModel: "sonar-pro",
    modelOptions: ["sonar-pro", "sonar", "sonar-reasoning-pro"],
    defaultBaseUrl: "",
    defaultApiPath: "",
    defaultAuthEnv: "PERPLEXITY_API_KEY",
    descriptionKey: "settings.provider.perplexity.description",
  },
  {
    provider: "ollama",
    label: providerLabel("ollama"),
    region: "Local",
    backend: "litellm",
    defaultModel: "ollama/deepseek-r1:14b",
    modelOptions: ["ollama/deepseek-r1:14b", "ollama/qwen2.5:14b", "ollama/llama3.1:8b", "ollama/bge-m3"],
    defaultBaseUrl: "http://127.0.0.1:11434",
    defaultApiPath: "",
    defaultAuthEnv: "",
    descriptionKey: "settings.provider.ollama.description",
  },
  {
    provider: "openai_compatible",
    label: providerLabel("openai_compatible"),
    region: "Custom",
    backend: "auto",
    defaultModel: "custom-model",
    modelOptions: ["custom-model"],
    defaultBaseUrl: "http://127.0.0.1:8000/v1",
    defaultApiPath: "/chat/completions",
    defaultAuthEnv: "OPENAI_COMPATIBLE_API_KEY",
    descriptionKey: "settings.provider.openai_compatible.description",
  },
];

export const RISK_MODE_DESCRIPTION_KEYS: Record<string, string> = {
  safe_mode: "settings.risk.safe_mode.description",
  manual_review: "settings.risk.manual_review.description",
  open_mode: "settings.risk.open_mode.description",
};

export const ROLE_LABELS = MODEL_AGENT_ROLE_LABELS;

export function roleLabel(role: string, L: Localizer) {
  const v3Key = `runtimeV3.role.${role}.label`;
  const v3Label = L(v3Key);
  if (v3Label !== v3Key) return v3Label;
  const legacyKey = `settings.role.${role}.label`;
  const legacyLabel = L(legacyKey);
  return legacyLabel === legacyKey ? role : legacyLabel;
}

export function roleDescription(role: string, L: Localizer) {
  const v3Key = `runtimeV3.role.${role}.description`;
  const v3Description = L(v3Key);
  if (v3Description !== v3Key) return v3Description;
  const legacyKey = `settings.role.${role}.description`;
  const legacyDescription = L(legacyKey);
  return legacyDescription === legacyKey ? "" : legacyDescription;
}

function localizedValue(L: Localizer, key: string, fallback: string): string {
  const translated = L(key);
  return translated !== key ? translated : fallback;
}

export function shortStatusLabel(value: string | null | undefined, L: Localizer) {
  const status = value || "";
  const normalized = status === "warn" ? "warning" : status;
  return normalized
    ? localizedValue(L, `settings.status.${normalized}`, status)
    : L("generated.unknown");
}

export function settingsActionLabel(value: string, L: Localizer) {
  // A code from the producer wins over any sentence rule: the platform's own next-step
  // codes are a closed set with copy of their own, and matching them by pattern would put
  // the reader's language behind a regex again.
  const code = String(value || "").trim().toLowerCase();
  const codeKey = SETTINGS_ACTION_LABELS[code];
  if (codeKey) return L(codeKey);
  // A code may carry detail after a colon, and the detail may be several facts (`|`-separated)
  // or even another code the console knows words for -- a readiness line like
  // `readiness_model_provider_status:...|readiness_model_key_ready|DEEPSEEK_API_KEY` says the
  // inner code's phrase, not the code (ledger C.177).  One level, by construction.
  const [head, ...rest] = String(value || "").split(":");
  const headKey = SETTINGS_ACTION_LABELS[head.trim().toLowerCase()];
  if (headKey) {
    const detail = rest.join(":").trim();
    if (!detail) return L(headKey);
    const params: Record<string, string> = {};
    detail.split("|").forEach((part, index) => {
      const piece = part.trim();
      const nestedKey = SETTINGS_ACTION_LABELS[piece.toLowerCase()];
      params[`value${index + 1}`] = nestedKey ? L(nestedKey) : piece;
    });
    return L(headKey, params);
  }
  // The system-status recommendations and the readiness remediations are codes now (see the
  // table above and `check-settings-actions.mjs`), so their sentence rules are gone rather
  // than kept as a second way to say the same thing.  What remains below is runtime-config
  // validation, which still publishes sentences.
  if (/litellm_dependency_unavailable_using_compatible_backend/i.test(value)) return L("settings.action.litellmFallback");
  if (/litellm_dependency_unavailable/i.test(value)) return L("settings.action.litellmMissing");
  if (/LiteLLM backend selected but the Python package is not importable/i.test(value)) return L("settings.action.litellmMissing");
  if (/Provider route is not configured/i.test(value)) return L("settings.action.providerRouteMissing");
  if (/Recorded replay fixture is not configured|selected file does not exist/i.test(value)) {
    return L("settings.action.recordedFixtureMissing");
  }
  return value;
}

export function storageBackendLabel(value: string | null | undefined, L: Localizer) {
  const backend = value || "";
  return backend
    ? localizedValue(L, `settings.storage.${backend}`, backend)
    : L("settings.storage.unknown");
}

export function providerFamilyLabel(value: string | null | undefined, L: Localizer) {
  const normalized = String(value || "auto").toLowerCase();
  return localizedValue(L, `settings.family.${normalized}`, value || L("settings.family.auto"));
}

export function providerRegionLabel(value: string | null | undefined, L: Localizer) {
  const normalized = String(value || "global").toLowerCase();
  return localizedValue(L, `settings.region.${normalized}`, value || L("settings.region.global"));
}

export function routeSelectionLabel(value: string | null | undefined, L: Localizer) {
  const normalized = String(value || "default").toLowerCase();
  return localizedValue(L, `settings.route.${normalized}`, value || L("settings.route.default"));
}

export function configSourceLabel(value: string | null | undefined, L: Localizer) {
  const normalized = String(value || "generated_default").toLowerCase();
  return localizedValue(L, `settings.configSource.${normalized}`, value || L("settings.configSource.generated_default"));
}

export function modelOptionsForProvider(provider: string | null | undefined, currentModel?: string | null): string[] {
  const preset = PRODUCT_PROVIDER_PRESETS.find((item) => item.provider === provider);
  const options = [currentModel || "", preset?.defaultModel || "", ...(preset?.modelOptions || [])]
    .map((item) => item.trim())
    .filter(Boolean);
  return [...new Set(options)];
}

export function roleProfileTone(profile?: RoleModelProviderStatus | null): string {
  if (!profile) return "neutral";
  if (profile.configured) return "ok";
  if (profile.inherit_default) return "neutral";
  return "warn";
}

export function pricingModelOptionsForProvider(
  provider: string | null | undefined,
  pricingModels: Array<{ model: string; input: number; output: number; cache_hit: number; status?: string }>,
): string[] {
  const p = (provider || "").toLowerCase();
  const keep = (name: string): boolean => {
    const n = name.toLowerCase();
    if (p.startsWith("deepseek")) return n.startsWith("deepseek");
    if (p === "openai") return n.startsWith("gpt") || n.startsWith("o");
    if (p === "anthropic" || p === "claude") return n.startsWith("claude");
    if (p.includes("gemini") || p === "google" || p === "google_gemini") return n.startsWith("gemini");
    if (p === "dashscope" || p.includes("qwen")) return n.startsWith("qwen");
    if (p === "moonshot" || p.includes("kimi")) return n.startsWith("kimi") || n.startsWith("moonshot");
    if (p === "zhipu" || p.includes("glm")) return n.startsWith("glm");
    if (p === "xai" || p.includes("grok")) return n.startsWith("grok");
    return true;
  };
  // The picker offers the current catalog for a provider; legacy/retired
  // entries stay in the file only for historical cost attribution.
  return pricingModels
    .filter((entry) => !entry.status || entry.status === "current")
    .map((entry) => entry.model)
    .filter(keep);
}
