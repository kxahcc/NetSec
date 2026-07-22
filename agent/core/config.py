from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from agent.core.models import AppConfig, LabConfig, LLMConfig, RunConfig, Scope


def _tuple(value: Any) -> tuple[Any, ...]:
    if value is None:
        return ()
    if isinstance(value, (list, tuple)):
        return tuple(value)
    return (value,)


def _string_tuple(value: Any) -> tuple[str, ...]:
    return tuple(str(item) for item in _tuple(value) if str(item).strip())


def load_yaml(path: str | Path) -> dict[str, Any]:
    with Path(path).open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    if not isinstance(data, dict):
        raise ValueError(f"Expected YAML mapping in {path}")
    return data


def load_app_config(path: str | Path) -> AppConfig:
    raw = load_yaml(path)

    lab_raw = raw.get("lab", {})
    run_raw = raw.get("run", {})
    scope_raw = raw.get("scope", {})
    llm_raw = raw.get("llm", {})

    return AppConfig(
        lab=LabConfig(
            name=str(lab_raw.get("name", "lab")),
            manifest=Path(lab_raw.get("manifest", "lab/target-manifest.yaml")),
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
            tool_schema_mode=str(run_raw.get("tool_schema_mode", "mcp_dynamic")),
            mcp_client_mode=str(run_raw.get("mcp_client_mode", "in_process")),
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
            local_fallback=dict(llm_raw.get("local_fallback", {})),
        ),
    )
