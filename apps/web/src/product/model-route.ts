/**
 * Provider and model-route names an operator reads.
 *
 * A route is stored as `provider/model[:role]` (`deepseek_official/deepseek-flash:primary`) and
 * the console used to print that string as-is. The provider half is machine vocabulary; this is
 * the one place that turns it into the name the settings page uses, so a route reads the same
 * everywhere.
 */

const PROVIDER_DISPLAY_NAMES: Record<string, string> = {
  deepseek_official: "DeepSeek",
  openai: "OpenAI",
  anthropic: "Anthropic Claude",
  gemini: "Google Gemini",
  google_gemini: "Google Gemini",
  dashscope: "Qwen / DashScope",
  moonshot: "Kimi / Moonshot",
  zhipu: "Zhipu GLM",
  doubao: "Doubao / Ark",
  openrouter: "OpenRouter",
  siliconflow: "SiliconFlow",
  groq: "Groq",
  mistral: "Mistral",
  xai: "xAI / Grok",
  perplexity: "Perplexity",
  together: "Together AI",
  vllm: "vLLM",
  recorded_replay: "Record / Replay",
  ollama: "Ollama",
  openai_compatible: "OpenAI-compatible",
};

export function providerLabel(providerId: string | null | undefined): string {
  const key = String(providerId || "").trim().toLowerCase();
  if (!key) return "";
  return PROVIDER_DISPLAY_NAMES[key] || key.replace(/_/g, " ");
}

/** `deepseek_official/deepseek-flash:primary` → `DeepSeek · deepseek-flash (primary)`. */
export function modelRouteLabel(route: string | null | undefined): string {
  const raw = String(route || "").trim();
  if (!raw) return "";
  const [routePart, rolePart] = raw.split(":", 2);
  const slash = routePart.indexOf("/");
  if (slash < 0) return raw;
  const provider = routePart.slice(0, slash);
  const model = routePart.slice(slash + 1);
  const head = model ? `${providerLabel(provider)} · ${model}` : providerLabel(provider);
  return rolePart ? `${head}（${rolePart}）` : head;
}
