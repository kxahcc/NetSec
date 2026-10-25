from __future__ import annotations

from pathlib import Path
from typing import Any
import os

import yaml

from agent.core.models import (
    AppConfig,
    BurpRuntimeConfig,
    IntegrationsConfig,
    LabConfig,
    LLMConfig,
    MetasploitRuntimeConfig,
    NetworkContextRuntimeConfig,
    RunConfig,
    Scope,
    ZapRuntimeConfig,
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


def local_integration_override_path() -> Path:
    """Operator overrides for ``integrations`` (written by the Web console).

    Anchored to the repository (``runtime/config/integrations.json``), not to
    the working directory, so the control plane and the CLI resolve the same
    file regardless of where they were started.
    """

    import os

    configured = str(os.environ.get("NETSEC_INTEGRATIONS_OVERRIDE") or "").strip()
    if configured:
        return Path(configured)
    return Path(__file__).resolve().parents[2] / "runtime" / "config" / "integrations.json"


def _merge_local_integration_overrides(integrations_raw: Any) -> dict[str, Any]:
    merged: dict[str, Any] = dict(integrations_raw) if isinstance(integrations_raw, dict) else {}
    path = local_integration_override_path()
    if not path.exists():
        return merged
    try:
        import json

        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return merged
    overrides = payload.get("integrations") if isinstance(payload, dict) else None
    if not isinstance(overrides, dict):
        return merged
    for key, value in overrides.items():
        if not isinstance(value, dict):
            continue
        current = merged.get(str(key))
        merged[str(key)] = {**(current if isinstance(current, dict) else {}), **value}
    return merged


def load_app_config(path: str | Path) -> AppConfig:
    raw = load_yaml(path)

    runtime_profile_raw = raw.get("runtime_profile", raw.get("lab", {}))
    run_raw = raw.get("run", {})
    scope_raw = raw.get("scope", {})
    llm_raw = raw.get("llm", {})
    integrations_raw = raw.get("integrations", {})
    # Operator overrides for the local service integrations (ZAP / Burp /
    # Metasploit RPC) live outside the read-only product defaults so the console
    # can enable them without anyone editing a committed file.  Merged here so
    # every consumer -- the tool executor, the readiness probes and the
    # control-plane projections -- reads one effective configuration.
    integrations_raw = _merge_local_integration_overrides(integrations_raw)
    metasploit_raw = integrations_raw.get("metasploit", {}) if isinstance(integrations_raw, dict) else {}
    burp_raw = integrations_raw.get("burp", {}) if isinstance(integrations_raw, dict) else {}
    zap_raw = integrations_raw.get("zap", {}) if isinstance(integrations_raw, dict) else {}
    network_context_raw = raw.get("network_context", {})

    return AppConfig(
        lab=LabConfig(
            name=str(runtime_profile_raw.get("name", "netsec-v2-runtime")),
            manifest=_optional_path(runtime_profile_raw.get("target_manifest") or runtime_profile_raw.get("manifest")),
        ),
        run=RunConfig(
            mode=str(run_raw.get("mode", "safe_mode")),
            output_dir=Path(run_raw.get("output_dir", "artifacts/runs")),
            require_human_gate_for=tuple(str(v) for v in _tuple(run_raw.get("require_human_gate_for"))),
            subagent_fanout_min_channels=int(run_raw.get("subagent_fanout_min_channels", 2)),
            subagent_fanout_max_groups=int(run_raw.get("subagent_fanout_max_groups", 4)),
            # same default as the shipped runtime defaults and the dataclass --
            # a config that omits the key must not silently turn the model off.
            model_routing=bool(run_raw.get("model_routing", True)),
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
            allowed_endpoints=tuple(str(v) for v in _tuple(scope_raw.get("allowed_endpoints"))),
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
            ),
            burp=BurpRuntimeConfig(
                enabled=_bool(burp_raw.get("enabled"), False),
                base_url=str(burp_raw.get("base_url", "http://127.0.0.1:1337")),
                api_key=str(burp_raw.get("api_key") or ""),
                api_key_env=str(burp_raw.get("api_key_env", "NETSEC_BURP_API_KEY")),
                request_timeout_seconds=int(burp_raw.get("request_timeout_seconds", 30)),
            ),
            zap=ZapRuntimeConfig(
                enabled=_bool(zap_raw.get("enabled"), False),
                base_url=str(zap_raw.get("base_url", "http://127.0.0.1:8080")),
                api_key=str(zap_raw.get("api_key", "")),
                api_key_env=str(zap_raw.get("api_key_env", "NETSEC_ZAP_API_KEY")),
                request_timeout_seconds=int(zap_raw.get("request_timeout_seconds", 60)),
            ),
        ),
        network_context=NetworkContextRuntimeConfig(
            mode=str(network_context_raw.get("mode", "builtin_direct_http")) if isinstance(network_context_raw, dict) else "builtin_direct_http",
            html_search_url=str(network_context_raw.get("html_search_url", "https://duckduckgo.com/html/")) if isinstance(network_context_raw, dict) else "https://duckduckgo.com/html/",
            untrusted_by_default=_bool(network_context_raw.get("untrusted_by_default"), True) if isinstance(network_context_raw, dict) else True,
            import_to_knowledge=_bool(network_context_raw.get("import_to_knowledge"), True) if isinstance(network_context_raw, dict) else True,
            ttl_seconds=int(network_context_raw.get("ttl_seconds", 604800)) if isinstance(network_context_raw, dict) else 604800,
        ),
    )


def apply_runtime_environment(app_config: AppConfig, *, overwrite: bool = True) -> dict[str, str]:
    """Apply config-driven integration environment for local tool adapters.

    CLI flags and Web/launcher injected secrets can still override these values after
    this function runs. Secret values are deliberately not returned in the snapshot.
    """

    # LiteLLM fetches a remote model cost map on first import by default, which
    # blocks startup for tens of seconds on restricted networks. The local
    # backup map is sufficient: NetSec derives its own budgets from the model
    # context window instead of relying on LiteLLM pricing metadata.
    os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")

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

    burp = app_config.integrations.burp
    set_env("NETSEC_BURP_ENABLED", "1" if burp.enabled else "0")
    set_env("NETSEC_BURP_BASE_URL", burp.base_url)
    set_env("NETSEC_BURP_API_KEY", burp.api_key or os.environ.get(burp.api_key_env, ""), secret=True)
    set_env("NETSEC_BURP_REQUEST_TIMEOUT", burp.request_timeout_seconds)

    zap = app_config.integrations.zap
    set_env("NETSEC_ZAP_ENABLED", "1" if zap.enabled else "0")
    set_env("NETSEC_ZAP_BASE_URL", zap.base_url)
    set_env("NETSEC_ZAP_API_KEY", zap.api_key or os.environ.get(zap.api_key_env, ""), secret=True)
    set_env("NETSEC_ZAP_REQUEST_TIMEOUT", zap.request_timeout_seconds)

    applied.update(apply_network_context_environment(app_config, overwrite=overwrite))

    return applied


def apply_network_context_environment(app_config: AppConfig, *, overwrite: bool = True) -> dict[str, str]:
    """Apply non-secret Knowledge Gateway direct-HTTP runtime defaults."""

    applied: dict[str, str] = {}

    def set_env(name: str, value: Any) -> None:
        if value in (None, ""):
            return
        if not overwrite and os.environ.get(name):
            return
        os.environ[name] = str(value)
        applied[name] = str(value)

    network_context = app_config.network_context
    set_env("NETSEC_NETWORK_CONTEXT_MODE", network_context.mode)
    set_env("NETSEC_HTML_SEARCH_URL", network_context.html_search_url)
    set_env("NETSEC_NETWORK_CONTEXT_IMPORT_TO_KNOWLEDGE", "1" if network_context.import_to_knowledge else "0")
    set_env("NETSEC_NETWORK_CONTEXT_UNTRUSTED_BY_DEFAULT", "1" if network_context.untrusted_by_default else "0")
    set_env("NETSEC_NETWORK_CONTEXT_TTL_SECONDS", network_context.ttl_seconds)

    return applied
