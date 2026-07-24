from __future__ import annotations

from pathlib import Path
from typing import Any
import os

import yaml

from agent.core.models import (
    AppConfig,
    IntegrationsConfig,
    LabConfig,
    LLMConfig,
    MetasploitRuntimeConfig,
    OnlineSearchRuntimeConfig,
    RunConfig,
    Scope,
)


def _tuple(value: Any) -> tuple[Any, ...]:
    if value is None:
        return ()
    if isinstance(value, (list, tuple)):
        return tuple(value)
    return (value,)


def _string_tuple(value: Any) -> tuple[str, ...]:
    return tuple(str(item) for item in _tuple(value) if str(item).strip())


def _bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _optional_path(value: Any) -> Path | None:
    if value in (None, ""):
        return None
    return Path(str(value))


def load_yaml(path: str | Path) -> dict[str, Any]:
    with Path(path).open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    if not isinstance(data, dict):
        raise ValueError(f"Expected YAML mapping in {path}")
    return data


def load_app_config(path: str | Path) -> AppConfig:
    raw = load_yaml(path)

    runtime_profile_raw = raw.get("runtime_profile", raw.get("lab", {}))
    run_raw = raw.get("run", {})
    scope_raw = raw.get("scope", {})
    llm_raw = raw.get("llm", {})
    integrations_raw = raw.get("integrations", {})
    metasploit_raw = integrations_raw.get("metasploit", {}) if isinstance(integrations_raw, dict) else {}
    online_search_raw = raw.get("online_search", {})
    online_providers_raw = online_search_raw.get("providers", {}) if isinstance(online_search_raw, dict) else {}
    duckduckgo_raw = online_providers_raw.get("duckduckgo_html", {}) if isinstance(online_providers_raw, dict) else {}
    searxng_raw = online_providers_raw.get("searxng", {}) if isinstance(online_providers_raw, dict) else {}
    tavily_raw = online_providers_raw.get("tavily", {}) if isinstance(online_providers_raw, dict) else {}

    return AppConfig(
        lab=LabConfig(
            name=str(runtime_profile_raw.get("name", "netsec-v2-runtime")),
            manifest=_optional_path(runtime_profile_raw.get("target_manifest") or runtime_profile_raw.get("manifest")),
        ),
        run=RunConfig(
            mode=str(run_raw.get("mode", "safe_recon")),
            output_dir=Path(run_raw.get("output_dir", "artifacts/runs")),
            require_human_gate_for=tuple(str(v) for v in _tuple(run_raw.get("require_human_gate_for"))),
            max_llm_turns=int(run_raw.get("max_llm_turns", 16)),
            context_token_budget=int(run_raw.get("context_token_budget", 131072)),
            transcript_compaction_message_threshold=int(run_raw.get("transcript_compaction_message_threshold", 48)),
            transcript_compaction_recent_messages=int(run_raw.get("transcript_compaction_recent_messages", 24)),
            transcript_compaction_high_watermark_tokens=int(
                run_raw.get("transcript_compaction_high_watermark_tokens", 64000)
            ),
            tool_schema_mode=str(run_raw.get("tool_schema_mode", "native_dynamic")),
            tool_client_mode=str(run_raw.get("tool_client_mode") or run_raw.get("mcp_client_mode") or "native"),
            mcp_client_mode=str(run_raw.get("mcp_client_mode") or run_raw.get("tool_client_mode") or "native"),
            mcp_remote_url=str(run_raw.get("mcp_remote_url") or "").strip() or None,
            mcp_stdio_command=_string_tuple(run_raw.get("mcp_stdio_command")),
            auto_skill_search=bool(run_raw.get("auto_skill_search", True)),
            max_auto_skills=int(run_raw.get("max_auto_skills", 3)),
            auto_knowledge_search=bool(run_raw.get("auto_knowledge_search", True)),
            max_auto_knowledge=int(run_raw.get("max_auto_knowledge", 3)),
            interactive_attack_surface_selection=bool(run_raw.get("interactive_attack_surface_selection", True)),
            attack_surface_focus=str(run_raw.get("attack_surface_focus") or "").strip() or None,
            interactive_control_strategy_selection=bool(run_raw.get("interactive_control_strategy_selection", True)),
            control_strategy=str(run_raw.get("control_strategy") or "").strip() or None,
            interactive_l4_command_selection=bool(run_raw.get("interactive_l4_command_selection", True)),
            l4_command=str(run_raw.get("l4_command") or "").strip() or None,
            interactive_impact_goal_selection=bool(run_raw.get("interactive_impact_goal_selection", True)),
            impact_goal=str(run_raw.get("impact_goal") or "").strip() or None,
            tool_output_analysis_enabled=bool(run_raw.get("tool_output_analysis_enabled", True)),
            tool_output_analysis_mode=str(run_raw.get("tool_output_analysis_mode", "target_facing")),
            tool_output_analysis_max_chars=int(run_raw.get("tool_output_analysis_max_chars", 6000)),
            flow_judge_enabled=bool(run_raw.get("flow_judge_enabled", True)),
            flow_judge_max_chars=int(run_raw.get("flow_judge_max_chars", 5000)),
        ),
        scope=Scope(
            allowed_hosts=tuple(str(v) for v in _tuple(scope_raw.get("allowed_hosts"))),
            denied_hosts=tuple(str(v) for v in _tuple(scope_raw.get("denied_hosts"))),
            allow_subnet_targets=bool(scope_raw.get("allow_subnet_targets", False)),
            max_hosts_per_run=int(scope_raw.get("max_hosts_per_run", 1)),
        ),
        llm=LLMConfig(
            provider=str(llm_raw.get("provider", "deepseek_official")),
            base_url=str(llm_raw.get("base_url", "https://api.deepseek.com")),
            api_path=str(llm_raw.get("api_path", "/chat/completions")),
            model=str(llm_raw.get("model", "deepseek-v4-pro")),
            auth_env=str(llm_raw.get("auth_env", "DEEPSEEK_API_KEY")),
            backend=str(llm_raw.get("backend", "auto")),
            local_fallback=dict(llm_raw.get("local_fallback", {})),
        ),
        integrations=IntegrationsConfig(
            metasploit=MetasploitRuntimeConfig(
                enabled=_bool(metasploit_raw.get("enabled"), True),
                adapter=str(metasploit_raw.get("adapter", "rpc")),
                auto_start_rpc=_bool(metasploit_raw.get("auto_start_rpc"), True),
                host=str(metasploit_raw.get("host", "127.0.0.1")),
                port=int(metasploit_raw.get("port", 55552)),
                ssl=_bool(metasploit_raw.get("ssl"), False),
                uri=str(metasploit_raw.get("uri", "/api/")),
                username=str(metasploit_raw.get("username", "msf")),
                password_env=str(metasploit_raw.get("password_env", "MSF_RPC_PASS")),
                password=str(metasploit_raw.get("password", "")),
                workspace=str(metasploit_raw.get("workspace", "netsec-agent")),
                timeout_seconds=int(metasploit_raw.get("timeout_seconds", 120)),
            )
        ),
        online_search=OnlineSearchRuntimeConfig(
            enabled=_bool(online_search_raw.get("enabled"), True) if isinstance(online_search_raw, dict) else True,
            default_mode=str(online_search_raw.get("default_mode", "auto")) if isinstance(online_search_raw, dict) else "auto",
            default_provider=str(online_search_raw.get("default_provider", "duckduckgo_html")) if isinstance(online_search_raw, dict) else "duckduckgo_html",
            untrusted_by_default=_bool(online_search_raw.get("untrusted_by_default"), True) if isinstance(online_search_raw, dict) else True,
            import_to_knowledge=_bool(online_search_raw.get("import_to_knowledge"), True) if isinstance(online_search_raw, dict) else True,
            ttl_seconds=int(online_search_raw.get("ttl_seconds", 604800)) if isinstance(online_search_raw, dict) else 604800,
            duckduckgo_enabled=_bool(duckduckgo_raw.get("enabled"), True) if isinstance(duckduckgo_raw, dict) else True,
            searxng_enabled=_bool(searxng_raw.get("enabled"), False) if isinstance(searxng_raw, dict) else False,
            searxng_base_url=str(searxng_raw.get("base_url", "http://127.0.0.1:8080")) if isinstance(searxng_raw, dict) else "http://127.0.0.1:8080",
            tavily_enabled=_bool(tavily_raw.get("enabled"), False) if isinstance(tavily_raw, dict) else False,
            tavily_api_key_env=str(tavily_raw.get("api_key_env", "TAVILY_API_KEY")) if isinstance(tavily_raw, dict) else "TAVILY_API_KEY",
        ),
    )


def apply_runtime_environment(app_config: AppConfig, *, overwrite: bool = True) -> dict[str, str]:
    """Apply config-driven integration environment for local tool adapters.

    CLI flags and Web/launcher injected secrets can still override these values after
    this function runs. Secret values are deliberately not returned in the snapshot.
    """

    msf = app_config.integrations.metasploit
    applied: dict[str, str] = {}

    def set_env(name: str, value: Any, *, secret: bool = False) -> None:
        if value in (None, ""):
            return
        if not overwrite and os.environ.get(name):
            return
        os.environ[name] = str(value)
        applied[name] = "***" if secret else str(value)

    if msf.enabled:
        set_env("NETSEC_MSF_ADAPTER", msf.adapter)
        set_env("NETSEC_MSF_AUTO_START", "1" if msf.auto_start_rpc else "0")
        set_env("MSF_RPC_HOST", msf.host)
        set_env("MSF_RPC_PORT", msf.port)
        set_env("MSF_RPC_SSL", "1" if msf.ssl else "0")
        set_env("MSF_RPC_URI", msf.uri)
        set_env("MSF_RPC_USER", msf.username)
        set_env("MSF_WORKSPACE", msf.workspace)
        set_env("MSF_RPC_TIMEOUT", msf.timeout_seconds)
        if msf.password_env and os.environ.get(msf.password_env):
            set_env("MSF_RPC_PASS", os.environ[msf.password_env], secret=True)
        elif msf.password:
            set_env("MSF_RPC_PASS", msf.password, secret=True)

    applied.update(apply_online_search_environment(app_config, overwrite=overwrite))

    return applied


def apply_online_search_environment(app_config: AppConfig, *, overwrite: bool = True) -> dict[str, str]:
    """Apply non-secret Knowledge Gateway / online-search runtime defaults."""

    applied: dict[str, str] = {}

    def set_env(name: str, value: Any) -> None:
        if value in (None, ""):
            return
        if not overwrite and os.environ.get(name):
            return
        os.environ[name] = str(value)
        applied[name] = str(value)

    search = app_config.online_search
    set_env("NETSEC_ONLINE_SEARCH_ENABLED", "1" if search.enabled else "0")
    set_env("NETSEC_ONLINE_SEARCH_DEFAULT_MODE", search.default_mode)
    set_env("NETSEC_ONLINE_SEARCH_DEFAULT_PROVIDER", search.default_provider)
    set_env("NETSEC_ONLINE_SEARCH_IMPORT_TO_KNOWLEDGE", "1" if search.import_to_knowledge else "0")
    set_env("NETSEC_ONLINE_SEARCH_UNTRUSTED_BY_DEFAULT", "1" if search.untrusted_by_default else "0")
    set_env("NETSEC_ONLINE_SEARCH_TTL_SECONDS", search.ttl_seconds)
    set_env("DUCKDUCKGO_ENABLED", "1" if search.enabled and search.duckduckgo_enabled else "0")
    if search.enabled and search.searxng_enabled:
        set_env("NETSEC_SEARXNG_URL", search.searxng_base_url)
    if search.enabled and search.tavily_enabled:
        set_env("NETSEC_TAVILY_API_KEY_ENV", search.tavily_api_key_env)

    return applied
