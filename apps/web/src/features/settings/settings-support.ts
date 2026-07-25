import type { Locale } from "../../i18n";
import type { ModelAgentRole, RoleModelProviderStatus } from "../../types";

export type ProductProviderPreset = {
  provider: string;
  label: string;
  region: string;
  backend: string;
  defaultModel: string;
  defaultBaseUrl: string;
  defaultApiPath: string;
  defaultAuthEnv: string;
  zhDescription: string;
  enDescription: string;
};

export type ApiProviderPreset = {
  provider: string;
  family?: string | null;
  backend?: string | null;
  default_base_url?: string | null;
  default_api_path?: string | null;
  default_auth_env?: string | null;
};

export const MODEL_AGENT_ROLES: ModelAgentRole[] = [
  "supervisor",
  "web_asset_intelligence",
  "host_pentest",
  "knowledge",
  "skill_distiller",
  "evidence_judge",
];

export const PRODUCT_PROVIDER_PRESETS: ProductProviderPreset[] = [
  {
    provider: "deepseek_official",
    label: "DeepSeek",
    region: "CN",
    backend: "litellm",
    defaultModel: "deepseek-chat",
    defaultBaseUrl: "https://api.deepseek.com",
    defaultApiPath: "/chat/completions",
    defaultAuthEnv: "DEEPSEEK_API_KEY",
    zhDescription: "默认推荐路线，适合先完成 Kali 实测与 Host Agent 验证。",
    enDescription: "Recommended default route for Kali validation and Host Agent runs.",
  },
  {
    provider: "openai",
    label: "OpenAI",
    region: "Global",
    backend: "litellm",
    defaultModel: "gpt-4.1",
    defaultBaseUrl: "https://api.openai.com/v1",
    defaultApiPath: "/chat/completions",
    defaultAuthEnv: "OPENAI_API_KEY",
    zhDescription: "通用云模型供应商，适合 Supervisor、Evidence Judge 与报告生成。",
    enDescription: "General cloud route for Supervisor, Evidence Judge and reporting.",
  },
  {
    provider: "anthropic",
    label: "Anthropic Claude",
    region: "Global",
    backend: "litellm",
    defaultModel: "claude-sonnet-4",
    defaultBaseUrl: "",
    defaultApiPath: "",
    defaultAuthEnv: "ANTHROPIC_API_KEY",
    zhDescription: "适合长上下文分析、计划修正和报告审阅。",
    enDescription: "Strong for long-context analysis, planning repair and report review.",
  },
  {
    provider: "gemini",
    label: "Google Gemini",
    region: "Global",
    backend: "litellm",
    defaultModel: "gemini-2.5-pro",
    defaultBaseUrl: "",
    defaultApiPath: "",
    defaultAuthEnv: "GEMINI_API_KEY",
    zhDescription: "适合多模态页面截图、长报告与辅助分析。",
    enDescription: "Useful for multimodal screenshots, long reports and auxiliary analysis.",
  },
  {
    provider: "dashscope",
    label: "Qwen / DashScope",
    region: "CN",
    backend: "litellm",
    defaultModel: "qwen-plus",
    defaultBaseUrl: "https://dashscope.aliyuncs.com/compatible-mode/v1",
    defaultApiPath: "/chat/completions",
    defaultAuthEnv: "DASHSCOPE_API_KEY",
    zhDescription: "国产云模型路线，适合 Web Asset Agent 与中文交互。",
    enDescription: "China cloud route for Web Asset Agent and Chinese interaction.",
  },
  {
    provider: "moonshot",
    label: "Kimi / Moonshot",
    region: "CN",
    backend: "litellm",
    defaultModel: "moonshot-v1-32k",
    defaultBaseUrl: "https://api.moonshot.cn/v1",
    defaultApiPath: "/chat/completions",
    defaultAuthEnv: "MOONSHOT_API_KEY",
    zhDescription: "适合长文本知识整理和中文报告。",
    enDescription: "Good for long Chinese knowledge synthesis and reports.",
  },
  {
    provider: "zhipu",
    label: "Zhipu GLM",
    region: "CN",
    backend: "litellm",
    defaultModel: "glm-4-plus",
    defaultBaseUrl: "https://open.bigmodel.cn/api/paas/v4",
    defaultApiPath: "/chat/completions",
    defaultAuthEnv: "ZHIPUAI_API_KEY",
    zhDescription: "可作为国产备用模型或评审角色模型。",
    enDescription: "Can be used as a China-region fallback or review model.",
  },
  {
    provider: "doubao",
    label: "Doubao / Ark",
    region: "CN",
    backend: "litellm",
    defaultModel: "doubao-pro-32k",
    defaultBaseUrl: "https://ark.cn-beijing.volces.com/api/v3",
    defaultApiPath: "/chat/completions",
    defaultAuthEnv: "ARK_API_KEY",
    zhDescription: "适合国产云模型多供应商冗余。",
    enDescription: "China cloud fallback route for provider redundancy.",
  },
  {
    provider: "openrouter",
    label: "OpenRouter",
    region: "Global",
    backend: "litellm",
    defaultModel: "openrouter/auto",
    defaultBaseUrl: "https://openrouter.ai/api/v1",
    defaultApiPath: "/chat/completions",
    defaultAuthEnv: "OPENROUTER_API_KEY",
    zhDescription: "统一接入多模型，适合快速切换与成本对比。",
    enDescription: "Multi-model routing for fast switching and cost comparison.",
  },
  {
    provider: "siliconflow",
    label: "SiliconFlow",
    region: "CN",
    backend: "litellm",
    defaultModel: "deepseek-ai/DeepSeek-V3",
    defaultBaseUrl: "https://api.siliconflow.cn/v1",
    defaultApiPath: "/chat/completions",
    defaultAuthEnv: "SILICONFLOW_API_KEY",
    zhDescription: "国产聚合路线，适合备用模型与 embedding 路线。",
    enDescription: "China aggregator route for fallback models and embeddings.",
  },
  {
    provider: "groq",
    label: "Groq",
    region: "Global",
    backend: "litellm",
    defaultModel: "llama-3.3-70b-versatile",
    defaultBaseUrl: "",
    defaultApiPath: "",
    defaultAuthEnv: "GROQ_API_KEY",
    zhDescription: "低延迟云模型路线，适合工具循环与摘要角色。",
    enDescription: "Low-latency cloud route for tool loops and summarization roles.",
  },
  {
    provider: "mistral",
    label: "Mistral",
    region: "Global",
    backend: "litellm",
    defaultModel: "mistral-large-latest",
    defaultBaseUrl: "",
    defaultApiPath: "",
    defaultAuthEnv: "MISTRAL_API_KEY",
    zhDescription: "国际云模型备用路线，适合角色模型路由。",
    enDescription: "International cloud fallback route for role model routing.",
  },
  {
    provider: "xai",
    label: "xAI / Grok",
    region: "Global",
    backend: "litellm",
    defaultModel: "grok-4",
    defaultBaseUrl: "",
    defaultApiPath: "",
    defaultAuthEnv: "XAI_API_KEY",
    zhDescription: "通过 LiteLLM 接入 xAI 模型，模型名可自由配置。",
    enDescription: "xAI route through LiteLLM with operator-controlled model names.",
  },
  {
    provider: "perplexity",
    label: "Perplexity",
    region: "Global",
    backend: "litellm",
    defaultModel: "sonar-pro",
    defaultBaseUrl: "",
    defaultApiPath: "",
    defaultAuthEnv: "PERPLEXITY_API_KEY",
    zhDescription: "适合联网推理实验和引用导向角色。",
    enDescription: "Useful for web-aware experiments and citation-oriented roles.",
  },
  {
    provider: "ollama",
    label: "Ollama",
    region: "Local",
    backend: "litellm",
    defaultModel: "ollama/deepseek-r1:14b",
    defaultBaseUrl: "http://127.0.0.1:11434",
    defaultApiPath: "",
    defaultAuthEnv: "",
    zhDescription: "本地模型路线，适合离线 dry-run、embedding 与低成本角色。",
    enDescription: "Local route for offline dry-run, embeddings and low-cost roles.",
  },
  {
    provider: "openai_compatible",
    label: "OpenAI-compatible",
    region: "Custom",
    backend: "legacy_openai_compatible",
    defaultModel: "custom-model",
    defaultBaseUrl: "http://127.0.0.1:8000/v1",
    defaultApiPath: "/chat/completions",
    defaultAuthEnv: "OPENAI_COMPATIBLE_API_KEY",
    zhDescription: "用于接入任意兼容 OpenAI Chat Completions 的供应商。",
    enDescription: "Connect any provider exposing an OpenAI-compatible chat API.",
  },
];

export const RISK_MODE_DESCRIPTIONS: Record<string, Record<Locale, string>> = {
  safe_mode: {
    "zh-CN": "默认执行非破坏性探测和低风险验证，适合首次资产梳理。",
    "en-US": "Runs non-destructive discovery and low-risk validation by default.",
  },
  manual_review: {
    "zh-CN": "Agent 可以提出高风险动作，但执行前需要用户确认，适合常规授权测试。",
    "en-US": "The Agent may propose high-risk actions, but operator approval is required before execution.",
  },
  open_mode: {
    "zh-CN": "在授权边界内放开 Agent 决策执行，适合隔离靶场和强授权实验。",
    "en-US": "Allows Agent-decided execution within the authorized boundary for isolated labs and explicit authorization.",
  },
};

export const ROLE_LABELS: Record<ModelAgentRole, string> = {
  supervisor: "Supervisor",
  web_asset_intelligence: "Web Asset Agent",
  host_pentest: "Host Pentest Agent",
  knowledge: "Knowledge",
  skill_distiller: "Skill Distiller",
  evidence_judge: "Evidence Judge",
};

export function roleDescription(role: ModelAgentRole, locale: Locale) {
  const zh: Record<ModelAgentRole, string> = {
    supervisor: "理解用户目标、拆分阶段、调度多 Agent 与人工确认。",
    web_asset_intelligence: "负责外部资产、Web/API 攻击面和非破坏性验证。",
    host_pentest: "负责 Host 深测、PoC、proof-loop 与 Command Primitive。",
    knowledge: "负责 RAG、网页引用和上下文压缩检索。",
    skill_distiller: "把成功路径沉淀为可审核的 Skill 草稿。",
    evidence_judge: "判定证据层级，避免把 banner、attempted 当成功。",
  };
  const en: Record<ModelAgentRole, string> = {
    supervisor: "Understands the goal, plans stages, coordinates Agents and operator decisions.",
    web_asset_intelligence: "Handles external assets, Web/API surface and non-destructive validation.",
    host_pentest: "Runs Host pentest, PoC, proof-loop and Command Primitive progression.",
    knowledge: "Handles RAG, webpage citations and context retrieval/compression.",
    skill_distiller: "Turns successful paths into reviewable Skill drafts.",
    evidence_judge: "Grades evidence and separates banner/attempted from proven success.",
  };
  return locale === "zh-CN" ? zh[role] : en[role];
}

export function shortStatusLabel(value: string | null | undefined, locale: Locale) {
  const status = value || "";
  if (locale !== "zh-CN") return status || "unknown";
  const zh: Record<string, string> = {
    configured: "已配置",
    missing: "未配置",
    ok: "正常",
    ready: "就绪",
    warning: "需处理",
    warn: "需处理",
    blocked: "阻塞",
    disabled: "关闭",
    enabled: "开启",
    pending: "待处理",
    approved: "已批准",
    rejected: "已拒绝",
    not_started: "未开始",
    not_run: "未运行",
    skipped_unconfigured: "因未配置而跳过",
    unavailable: "不可用",
    runtime_config: "运行配置",
    success: "成功",
    failed: "失败",
    error: "错误",
  };
  return zh[status] || status || "未知";
}

export function settingsActionLabel(value: string, locale: Locale) {
  if (locale !== "zh-CN") return value;
  if (/Configure a model provider and API key/i.test(value)) {
    return "先在「模型供应商」里配置默认模型和 API Key，再进行真实 LLM 执行。";
  }
  if (/PostgreSQL\/pgvector/i.test(value)) {
    return "Kali 实测建议启用 PostgreSQL/pgvector；内存模式只适合本地冒烟验证。";
  }
  if (/embedding provider/i.test(value) || /bge-m3/i.test(value)) {
    return "生产级 RAG 前请启用 Embedding，例如 Ollama bge-m3 或 OpenAI-compatible embedding。";
  }
  if (/Install .*Kali tools/i.test(value) || /missing .*tools/i.test(value) || /native Kali tools/i.test(value)) {
    return "根据部署验证结果安装缺失的 Kali 工具，并刷新环境检查。";
  }
  return value;
}

export function storageBackendLabel(value: string | null | undefined, locale: Locale) {
  const backend = value || "";
  if (locale !== "zh-CN") return backend || "unknown";
  const zh: Record<string, string> = {
    postgresql_pgvector: "PostgreSQL/pgvector",
    postgres: "PostgreSQL/pgvector",
    postgresql: "PostgreSQL/pgvector",
    pgvector: "PostgreSQL/pgvector",
    sqlite: "SQLite 轻量模式",
    memory: "内存模式",
    in_memory: "内存模式",
  };
  return zh[backend] || backend || "未知存储";
}

export function providerFamilyLabel(value: string | null | undefined, locale: Locale) {
  const normalized = String(value || "").toLowerCase();
  if (locale !== "zh-CN") return normalized || "auto";
  const zh: Record<string, string> = {
    auto: "自动",
    litellm: "LiteLLM",
    domestic_cloud: "国产云模型",
    international_cloud: "国际云模型",
    gateway: "模型网关",
    local: "本地模型",
    custom_endpoint: "自定义接口",
    legacy_openai_compatible: "OpenAI 兼容接口",
    ollama_legacy: "Ollama 本地接口",
  };
  return zh[normalized] || value || "自动";
}

export function routeSelectionLabel(value: string | null | undefined, locale: Locale) {
  const normalized = String(value || "").toLowerCase();
  if (locale !== "zh-CN") return normalized || "default";
  const zh: Record<string, string> = {
    primary: "主路线",
    default: "默认路线",
    inherited: "继承默认",
    override: "独立路线",
    fallback: "备用路线",
  };
  return zh[normalized] || value || "默认路线";
}

export function configSourceLabel(value: string | null | undefined, locale: Locale) {
  const normalized = String(value || "").toLowerCase();
  if (locale !== "zh-CN") return normalized || "default";
  const zh: Record<string, string> = {
    runtime_config: "运行配置",
    example_default: "示例配置",
    generated_default: "默认配置",
    user_config: "用户配置",
  };
  return zh[normalized] || value || "默认配置";
}

export function roleProfileTone(profile?: RoleModelProviderStatus | null): string {
  if (!profile) return "neutral";
  if (profile.configured) return "ok";
  if (profile.inherit_default) return "neutral";
  return "warn";
}
