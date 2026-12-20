from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from agent.providers.llm.litellm_provider import (
    litellm_api_base,
    litellm_custom_provider,
    litellm_model_name,
    provider_key,
)
from agent.providers.llm.reasoning import REASONING_EFFORT_LEVELS

from .model_catalog import model_catalog_entry
from .model_provider_routing import litellm_available, resolve_provider_backend
from .model_provider_types import ModelProviderStatus


MODEL_PROVIDER_BACKENDS: tuple[str, ...] = (
    "auto",
    "litellm",
    "openai_compatible",
    "ollama",
    "recorded_replay",
)
class ModelProviderPreset(BaseModel):
    """Operator-facing provider preset, without pinning the product to a static model list."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: str
    backend: str = "litellm"
    label: str
    default_base_url: str | None = None
    default_api_path: str | None = "/chat/completions"
    default_auth_env: str | None = None
    requires_api_key: bool = True
    family: str = ""
    notes: str = ""


class ModelProviderCapability(BaseModel):
    """Safe provider capability view used by Web and readiness checks."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = "netsec.runtime_v3_model_provider_capability/1"
    provider: str
    backend: str
    resolved_backend: str
    model: str
    configured: bool
    requires_api_key: bool
    auth_env: str | None = None
    base_url: str | None = None
    api_path: str | None = None
    litellm_available: bool
    litellm_model: str
    api_base_hint: str | None = None
    custom_llm_provider: str | None = None
    supports_tool_calling: bool
    supports_json_mode: bool
    supports_streaming: bool
    supports_prompt_cache: bool = False
    supports_multimodal: bool = False
    supports_reasoning: bool = False
    context_window_tokens: int | None = None
    max_output_tokens: int | None = None
    input_cost_per_million: float | None = None
    output_cost_per_million: float | None = None
    cache_read_cost_per_million: float | None = None
    cache_write_cost_per_million: float | None = None
    pricing_source: str = ""
    metadata_source: str = "static"
    reasoning_effort_options: tuple[str, ...] = Field(default_factory=lambda: REASONING_EFFORT_LEVELS)
    provider_family: str = ""
    warnings: tuple[str, ...] = Field(default_factory=tuple)
    recommended_backend: str = "litellm"


class ModelProviderCapabilityCatalog(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = "netsec.runtime_v3_model_provider_capability_catalog/1"
    litellm_available: bool
    default_backend: str
    supported_backends: tuple[str, ...] = MODEL_PROVIDER_BACKENDS
    presets: tuple[ModelProviderPreset, ...] = Field(default_factory=tuple)
    active_provider: ModelProviderCapability
    role_capabilities: tuple[ModelProviderCapability, ...] = Field(default_factory=tuple)
    reasoning_effort_options: tuple[str, ...] = Field(default_factory=lambda: REASONING_EFFORT_LEVELS)

def provider_presets() -> tuple[ModelProviderPreset, ...]:
    return (
        ModelProviderPreset(
            provider="openai",
            label="OpenAI",
            default_base_url="https://api.openai.com/v1",
            default_api_path="/chat/completions",
            default_auth_env="OPENAI_API_KEY",
            family="international_cloud",
            notes="Use model names from the selected account/project; LiteLLM handles OpenAI chat/tool calls.",
        ),
        ModelProviderPreset(
            provider="anthropic",
            label="Anthropic Claude",
            default_base_url=None,
            default_api_path="/chat/completions",
            default_auth_env="ANTHROPIC_API_KEY",
            family="international_cloud",
            notes="Claude models are routed through LiteLLM with Anthropic-compatible tool call normalization.",
        ),
        ModelProviderPreset(
            provider="google_gemini",
            label="Google Gemini",
            default_base_url=None,
            default_api_path="/chat/completions",
            default_auth_env="GEMINI_API_KEY",
            family="international_cloud",
            notes="Gemini routing uses LiteLLM; keep model names configurable instead of pinning a static list.",
        ),
        ModelProviderPreset(
            provider="deepseek_official",
            label="DeepSeek",
            default_base_url="https://api.deepseek.com",
            default_api_path="/chat/completions",
            default_auth_env="DEEPSEEK_API_KEY",
            family="domestic_cloud",
            notes="Default NetSec route; prefers LiteLLM and falls back to the built-in OpenAI-compatible client when LiteLLM is unavailable.",
        ),
        ModelProviderPreset(
            provider="dashscope",
            label="Alibaba Cloud DashScope / Qwen",
            default_base_url="https://dashscope.aliyuncs.com/compatible-mode/v1",
            default_api_path="/chat/completions",
            default_auth_env="DASHSCOPE_API_KEY",
            family="domestic_cloud",
            notes="Use Qwen/DashScope model identifiers supported by the configured account and LiteLLM.",
        ),
        ModelProviderPreset(
            provider="moonshot",
            label="Moonshot / Kimi",
            default_base_url="https://api.moonshot.ai/v1",
            default_api_path="/chat/completions",
            default_auth_env="MOONSHOT_API_KEY",
            family="domestic_cloud",
            notes="Kimi/Moonshot models stay configurable and route through the shared provider backend.",
        ),
        ModelProviderPreset(
            provider="zhipu",
            label="Zhipu / GLM",
            # Zhipu speaks the OpenAI wire protocol at this endpoint, and the installed
            # LiteLLM has no native `zhipu` provider: `auto` picks the direct client,
            # and a forced LiteLLM backend routes through its OpenAI passthrough with
            # this base URL.  Without a base URL the direct client had nowhere to call
            # and LiteLLM answered "LLM Provider NOT provided".
            backend="auto",
            default_base_url="https://open.bigmodel.cn/api/paas/v4",
            default_api_path="/chat/completions",
            default_auth_env="ZHIPUAI_API_KEY",
            family="domestic_cloud",
            notes="GLM-family routing through the OpenAI-compatible endpoint; model name remains operator controlled.",
        ),
        ModelProviderPreset(
            provider="siliconflow",
            label="SiliconFlow",
            default_base_url="https://api.siliconflow.cn/v1",
            default_api_path="/chat/completions",
            default_auth_env="SILICONFLOW_API_KEY",
            family="gateway",
            notes="Gateway provider for multiple hosted models; NetSec stores only route metadata and local secret env.",
        ),
        ModelProviderPreset(
            provider="openrouter",
            label="OpenRouter",
            default_base_url="https://openrouter.ai/api/v1",
            default_api_path="/chat/completions",
            default_auth_env="OPENROUTER_API_KEY",
            family="gateway",
            notes="Gateway route for international and open-weight models; use role budgets to control cost.",
        ),
        ModelProviderPreset(
            provider="doubao",
            label="Volcengine Doubao / Ark",
            default_base_url="https://ark.cn-beijing.volces.com/api/v3",
            default_api_path="/chat/completions",
            default_auth_env="ARK_API_KEY",
            family="domestic_cloud",
            notes="Volcengine/Doubao route through LiteLLM; keep concrete model identifiers operator controlled.",
        ),
        ModelProviderPreset(
            provider="groq",
            label="Groq",
            default_base_url="https://api.groq.com/openai/v1",
            default_api_path="/chat/completions",
            default_auth_env="GROQ_API_KEY",
            family="international_cloud",
            notes="Low-latency hosted model route through LiteLLM for tool-loop and summarization roles.",
        ),
        ModelProviderPreset(
            provider="mistral",
            label="Mistral",
            default_base_url="https://api.mistral.ai/v1",
            default_api_path="/chat/completions",
            default_auth_env="MISTRAL_API_KEY",
            family="international_cloud",
            notes="Mistral route through LiteLLM; useful as a configurable international cloud fallback.",
        ),
        ModelProviderPreset(
            provider="xai",
            label="xAI / Grok",
            default_base_url="https://api.x.ai/v1",
            default_api_path="/chat/completions",
            default_auth_env="XAI_API_KEY",
            family="international_cloud",
            notes="xAI route through LiteLLM with model names controlled by the operator.",
        ),
        ModelProviderPreset(
            provider="perplexity",
            label="Perplexity",
            default_base_url="https://api.perplexity.ai",
            default_api_path="/chat/completions",
            default_auth_env="PERPLEXITY_API_KEY",
            family="international_cloud",
            notes="Perplexity route through LiteLLM; useful for provider experiments and citation-oriented roles.",
        ),
        ModelProviderPreset(
            provider="together",
            label="Together AI",
            default_base_url="https://api.together.xyz/v1",
            default_api_path="/chat/completions",
            default_auth_env="TOGETHER_API_KEY",
            family="gateway",
            notes="Hosted open-weight model gateway through LiteLLM.",
        ),
        ModelProviderPreset(
            provider="openai_compatible",
            label="Custom OpenAI-compatible",
            default_base_url="http://127.0.0.1:8000/v1",
            default_api_path="/chat/completions",
            default_auth_env="MODEL_API_KEY",
            family="custom_endpoint",
            notes="Use for vLLM, LM Studio, corporate gateways or other OpenAI-compatible endpoints.",
        ),
        ModelProviderPreset(
            provider="ollama",
            label="Ollama",
            default_base_url="http://127.0.0.1:11434",
            default_api_path="/api/chat",
            default_auth_env=None,
            requires_api_key=False,
            family="local",
            notes="Local model route; useful for offline testing, fallback and low-risk summarization roles.",
        ),
        ModelProviderPreset(
            provider="vllm",
            label="vLLM",
            default_base_url="http://127.0.0.1:8000/v1",
            default_api_path="/chat/completions",
            default_auth_env=None,
            requires_api_key=False,
            family="local",
            notes="Self-hosted OpenAI-compatible runtime; configure base URL and model served by vLLM.",
        ),
    )

def model_provider_capability(status: ModelProviderStatus) -> ModelProviderCapability:
    provider = status.provider
    backend = status.backend or "auto"
    resolved_backend = status.resolved_backend or resolve_provider_backend(provider=provider, backend=backend)
    normalized = provider_key(provider)
    effective_provider = "recorded_replay" if resolved_backend == "recorded_replay" else normalized
    family = _provider_family(effective_provider)
    warnings: list[str] = []
    if resolved_backend == "litellm" and not litellm_available():
        warnings.append("LiteLLM backend selected but the Python package is not importable in this environment.")
    if not status.configured and resolved_backend == "recorded_replay":
        warnings.append("Recorded replay fixture is not configured or the selected file does not exist.")
    elif not status.configured:
        warnings.append("Provider route is not configured; set the referenced auth_env secret or choose a local route.")
    if resolved_backend != "recorded_replay" and normalized in {"openai_compatible", "vllm", "lmstudio"} and not status.base_url:
        warnings.append("OpenAI-compatible backends should define base_url so the worker can route requests.")
    catalog_entry = model_catalog_entry(provider, status.model)

    def metadata_bool(name: str, fallback: bool) -> bool:
        value = getattr(catalog_entry, name, None) if catalog_entry is not None else None
        return bool(value) if value is not None else fallback

    static_tool_support = effective_provider not in {"recorded", "recorded_replay", "fixture"}
    supports_tool_calling = metadata_bool("supports_tool_calling", static_tool_support)
    supports_json_mode = metadata_bool("supports_json_mode", supports_tool_calling)
    supports_streaming = metadata_bool("supports_streaming", supports_tool_calling)
    supports_prompt_cache = metadata_bool(
        "supports_prompt_cache",
        normalized
        in {"openai", "anthropic", "deepseek", "deepseek_official", "google", "google_gemini", "gemini"},
    )
    supports_multimodal = metadata_bool(
        "supports_vision",
        normalized in {"openai", "anthropic", "google", "google_gemini", "gemini"},
    )
    supports_reasoning = metadata_bool("supports_reasoning", False)
    context_window = (
        catalog_entry.context_window_tokens
        if catalog_entry is not None and catalog_entry.context_window_tokens
        else _context_window_hint(status.model)
    )
    return ModelProviderCapability(
        provider=provider,
        backend=backend,
        resolved_backend=resolved_backend,
        model=status.model,
        configured=status.configured,
        requires_api_key=not _local_no_key_provider(effective_provider),
        auth_env=status.auth_env,
        base_url=status.base_url,
        api_path=status.api_path,
        litellm_available=litellm_available(),
        litellm_model=litellm_model_name(provider, status.model),
        api_base_hint=litellm_api_base(status.base_url, status.api_path),
        custom_llm_provider=litellm_custom_provider(provider),
        supports_tool_calling=supports_tool_calling,
        supports_json_mode=supports_json_mode,
        supports_streaming=supports_streaming,
        supports_prompt_cache=supports_prompt_cache,
        supports_multimodal=supports_multimodal,
        supports_reasoning=supports_reasoning,
        context_window_tokens=context_window,
        max_output_tokens=catalog_entry.max_output_tokens if catalog_entry is not None else None,
        input_cost_per_million=catalog_entry.input_cost_per_million if catalog_entry is not None else None,
        output_cost_per_million=catalog_entry.output_cost_per_million if catalog_entry is not None else None,
        cache_read_cost_per_million=catalog_entry.cache_read_cost_per_million if catalog_entry is not None else None,
        cache_write_cost_per_million=catalog_entry.cache_write_cost_per_million if catalog_entry is not None else None,
        pricing_source=catalog_entry.pricing_source if catalog_entry is not None else "",
        metadata_source=catalog_entry.metadata_source if catalog_entry is not None else "static",
        reasoning_effort_options=REASONING_EFFORT_LEVELS if supports_reasoning else (),
        provider_family=family,
        warnings=tuple(warnings),
        recommended_backend=(
            "recorded_replay"
            if effective_provider in {"recorded", "recorded_replay", "fixture"}
            else "litellm"
            if litellm_available()
            else "ollama"
            if normalized.startswith("ollama") or normalized in {"local", "deephat"}
            else "openai_compatible"
        ),
    )

def _provider_family(normalized_provider: str) -> str:
    families = (
        ({"deepseek_official", "deepseek", "qwen", "qwen_dashscope", "dashscope", "alibaba_dashscope", "moonshot", "kimi", "zhipu", "glm", "doubao", "doubao_ark", "ark", "volcengine", "bytedance"}, "domestic_cloud"),
        ({"openai", "azure", "azure_openai", "anthropic", "claude", "google", "google_gemini", "gemini", "groq", "mistral", "cohere", "xai", "grok", "bedrock", "aws_bedrock", "replicate", "perplexity"}, "international_cloud"),
        ({"openrouter", "siliconflow", "together", "together_ai", "fireworks", "fireworks_ai"}, "gateway"),
        ({"ollama", "local", "local_ollama", "vllm", "lmstudio", "deephat"}, "local"),
        ({"recorded", "recorded_replay", "replay", "fixture"}, "offline_replay"),
    )
    for providers, family in families:
        if normalized_provider in providers:
            return family
    if normalized_provider.endswith("_compatible"):
        return "custom_endpoint"
    return "custom"

def _local_no_key_provider(normalized_provider: str) -> bool:
    return normalized_provider in {"ollama", "local", "local_ollama", "vllm", "lmstudio", "deephat", "recorded", "recorded_replay", "fixture"}

def _context_window_hint(model: str) -> int | None:
    normalized = str(model or "").lower()
    # DeepSeek Flash exposes a 1M-token window for this deployment.  Keep the
    # model-specific hint ahead of the generic deepseek=128K rule; otherwise a
    # valid role budget is silently capped back to 117,964 tokens.
    if normalized in {"deepseek-flash", "deepseek-flash-latest"}:
        return 1_000_000
    if "gpt-4.1" in normalized:
        return 400_000
    rules = (
        (("deepseek", "qwen", "kimi", "moonshot", "glm", "gpt-5", "gpt-4o"), 131_072),
        (("claude",), 200_000),
        (("gemini",), 1_000_000),
        (("doubao", "ark"), 256_000),
        (("1m", "1000000"), 1_000_000),
        (("256k", "250k"), 262_144),
        (("200k",), 200_000),
        (("128k", "131072"), 131_072),
        (("64k", "65536"), 65_536),
        (("32k", "32768"), 32_768),
    )
    for tokens, window in rules:
        if any(token in normalized for token in tokens):
            return window
    return None

__all__ = [
    "MODEL_PROVIDER_BACKENDS",
    "ModelProviderPreset",
    "ModelProviderCapability",
    "ModelProviderCapabilityCatalog",
    "provider_presets",
    "model_provider_capability",
    "_provider_family",
    "_local_no_key_provider",
    "_context_window_hint",
]
