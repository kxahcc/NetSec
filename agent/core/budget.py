from __future__ import annotations

from copy import deepcopy
from dataclasses import asdict, dataclass, replace
import json
from typing import Any


DEFAULT_CONTEXT_TOKEN_BUDGET = 131072


def resolve_context_token_budget(
    *,
    explicit_budget: int | None = None,
    provider: str | None = None,
    model: str | None = None,
) -> int:
    """Return a generous, provider-aware context budget.

    The project should not clamp DeepSeek-V4-Pro to a small demo-sized window.
    When an explicit budget exists, respect it. Otherwise infer a sensible
    default from the configured provider/model family.
    """

    if explicit_budget is not None:
        try:
            value = int(explicit_budget)
        except (TypeError, ValueError):
            value = 0
        if value > 0:
            return value

    provider_text = str(provider or "").strip().lower()
    model_text = str(model or "").strip().lower()

    if provider_text.startswith("deepseek"):
        if "v4" in model_text or "pro" in model_text:
            return 131072
        return 65536
    if provider_text in {"ollama", "local", "deephat"}:
        if "7b" in model_text or "qwen" in model_text:
            return 32768
        return 49152
    return DEFAULT_CONTEXT_TOKEN_BUDGET


@dataclass(frozen=True)
class CompressionLayerReport:
    layer: str
    applied: bool
    estimated_tokens_before: int
    estimated_tokens_after: int
    actions: tuple[str, ...]


@dataclass(frozen=True)
class ContextBudgetReport:
    strategy: str
    estimated_tokens_before: int
    estimated_tokens_after: int
    token_budget: int
    trims_applied: tuple[str, ...]
    compression_layers: tuple[CompressionLayerReport, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def estimate_token_count(value: Any) -> int:
    """Cheap deterministic estimate suitable for budget decisions before API calls."""

    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    # A conservative text/token approximation keeps us independent of provider tokenizers.
    return max(1, len(raw) // 4)


def fit_context_to_budget(
    context: dict[str, Any],
    token_budget: int = DEFAULT_CONTEXT_TOKEN_BUDGET,
) -> tuple[dict[str, Any], ContextBudgetReport]:
    """Fit runtime context using stable-prefix, recap, and working-window guards."""

    fitted = deepcopy(context)
    before = estimate_token_count(fitted)
    trims: list[str] = []
    compression_layers: list[CompressionLayerReport] = []
    mutable = fitted.get("working_window") if isinstance(fitted.get("working_window"), dict) else fitted
    three_layer = isinstance(fitted.get("working_window"), dict)

    layer1_before = before
    if three_layer:
        layer1_actions = (
            "preserve stable_prefix as the cacheable control surface",
            "keep session_recap available to the model as the carry-forward memory block",
        )
        layer1_layer = "stable_prefix_guard"
    else:
        layer1_actions = (
            "preserve run scope attack_chain and response_contract as the stable control surface",
            "keep memory strategy and phase guidance available to the model",
        )
        layer1_layer = "structural_guard"
    compression_layers.append(
        CompressionLayerReport(
            layer=layer1_layer,
            applied=True,
            estimated_tokens_before=layer1_before,
            estimated_tokens_after=layer1_before,
            actions=layer1_actions,
        )
    )

    layer2_before = estimate_token_count(fitted)
    if layer2_before > token_budget:
        _trim_recap_detail(fitted, max_items=5, text_limit=220)
        trims.append("session_recap_detail_compact")
    layer2_after = estimate_token_count(fitted)
    compression_layers.append(
        CompressionLayerReport(
            layer="session_recap_guard" if three_layer else "memory_block_guard",
            applied=layer2_after < layer2_before,
            estimated_tokens_before=layer2_before,
            estimated_tokens_after=layer2_after,
            actions=(
                "preserve recap headline goal known-state and open questions",
                "bound verbose recent observation snippets inside the recap",
                "keep resume metadata intact for continuation",
            ),
        )
    )

    layer3_before = layer2_after
    if layer3_before > token_budget:
        _distill_tool_results(mutable, summary_limit=700, max_findings=8, max_artifacts=5)
        _trim_tool_metadata(mutable, note_limit=160, max_retry=3)
        trims.extend(["tool_result_distillation", "tool_metadata_compact"])
    layer3_after = estimate_token_count(fitted)
    compression_layers.append(
        CompressionLayerReport(
            layer="tool_result_distillation",
            applied=layer3_after < layer3_before,
            estimated_tokens_before=layer3_before,
            estimated_tokens_after=layer3_after,
            actions=(
                "summarize long tool outputs before they enter the model window",
                "cap parsed findings and artifact path lists",
                "compact tool descriptions while leaving tool ids and risk flags visible",
            ),
        )
    )

    layer4_before = layer3_after
    if layer4_before > token_budget:
        if three_layer:
            _limit_list(mutable, ("recent_observations",), 4)
            _limit_list(mutable, ("recent_failures",), 4)
            _limit_list(mutable, ("state", "candidates"), 6)
            _limit_list(mutable, ("state", "services"), 6)
            _limit_list(mutable, ("state", "hypotheses"), 6)
        else:
            _limit_list(fitted, ("recent_observations",), 4)
            _limit_list(fitted, ("recent_failures",), 4)
            _limit_list(fitted, ("state", "candidates"), 6)
            _limit_list(fitted, ("state", "services"), 6)
            _limit_list(fitted, ("state", "hypotheses"), 6)
        trims.append("salience_window_compact")
    layer4_after = estimate_token_count(fitted)
    compression_layers.append(
        CompressionLayerReport(
            layer="salience_window_compaction",
            applied=layer4_after < layer4_before,
            estimated_tokens_before=layer4_before,
            estimated_tokens_after=layer4_after,
            actions=(
                "shrink recent observation and failure windows after salience ranking",
                "cap candidate service and hypothesis lists",
                "keep latest high-signal items selected by memory.py",
            ),
        )
    )

    if estimate_token_count(fitted) > token_budget:
        _distill_tool_results(mutable, summary_limit=360, max_findings=4, max_artifacts=3)
        _limit_list(mutable, ("available_tools",), 12)
        _limit_list(fitted, ("stable_prefix", "available_tools"), 12)
        _limit_list(mutable, ("available_unregistered_tools",), 8)
        _trim_recap_detail(fitted, max_items=3, text_limit=160)
        trims.extend(["emergency_tool_result_360", "available_tools_12", "available_unregistered_tools_8", "emergency_recap_detail"])

    if estimate_token_count(fitted) > token_budget:
        _hard_cap_context(fitted, token_budget=token_budget)
        trims.append("hard_budget_cap")

    after = estimate_token_count(fitted)
    compression_layers.append(
        CompressionLayerReport(
            layer="emergency_tail_trim",
            applied=after < layer4_after,
            estimated_tokens_before=layer4_after,
            estimated_tokens_after=after,
            actions=(
                "apply final low-value tail trimming only when earlier layers exceed budget",
                "preserve stable prefix session recap skeleton and response contract",
                "cap visible tool list as the last resort",
            ),
        )
    )

    report = ContextBudgetReport(
        strategy="three_layer_five_pass_runtime_compaction",
        estimated_tokens_before=before,
        estimated_tokens_after=after,
        token_budget=token_budget,
        trims_applied=tuple(trims),
        compression_layers=tuple(compression_layers),
    )
    for _ in range(6):
        fitted["context_budget"] = report.to_dict()
        final_after = estimate_token_count(fitted)
        if final_after <= token_budget:
            report = replace(report, estimated_tokens_after=final_after)
            break
        if final_after == report.estimated_tokens_after:
            break
        if final_after > token_budget:
            _hard_cap_context(fitted, token_budget=token_budget)
            final_after = estimate_token_count(fitted)
        report = replace(report, estimated_tokens_after=final_after)
    fitted["context_budget"] = report.to_dict()
    return fitted, report


def _distill_tool_results(
    context: dict[str, Any],
    *,
    summary_limit: int,
    max_findings: int,
    max_artifacts: int,
) -> None:
    for key in ("recent_observations", "recent_failures"):
        for item in context.get(key, []):
            if isinstance(item, dict):
                summary = str(item.get("summary") or "")
                if len(summary) > summary_limit:
                    item["summary"] = summary[:summary_limit] + "\n...[runtime-compacted]"
                findings = item.get("parsed_findings")
                if isinstance(findings, list):
                    item["parsed_findings"] = findings[:max_findings]
                artifacts = item.get("artifact_paths")
                if isinstance(artifacts, list):
                    item["artifact_paths"] = artifacts[:max_artifacts]


def _trim_recap_detail(context: dict[str, Any], *, max_items: int, text_limit: int) -> None:
    recap = context.get("session_recap")
    if not isinstance(recap, dict):
        return
    signal = recap.get("recent_signal")
    if isinstance(signal, dict):
        for key in ("observations", "failures", "notes"):
            value = signal.get(key)
            if isinstance(value, list):
                signal[key] = value[:max_items]
        for key in ("observations", "failures"):
            entries = signal.get(key)
            if not isinstance(entries, list):
                continue
            for item in entries:
                if not isinstance(item, dict):
                    continue
                summary = str(item.get("summary") or "")
                if len(summary) > text_limit:
                    item["summary"] = summary[:text_limit] + "\n...[recap-compacted]"
                findings = item.get("parsed_findings")
                if isinstance(findings, list):
                    item["parsed_findings"] = findings[:max_items]
                artifacts = item.get("artifact_paths")
                if isinstance(artifacts, list):
                    item["artifact_paths"] = artifacts[:max_items]
    known_state = recap.get("known_state")
    if isinstance(known_state, dict):
        for key in ("open_services", "candidates", "hypotheses", "gates"):
            value = known_state.get(key)
            if isinstance(value, list):
                known_state[key] = value[:max_items]
    questions = recap.get("open_questions")
    if isinstance(questions, list):
        recap["open_questions"] = [str(item)[:text_limit] for item in questions[:max_items]]


def _trim_tool_metadata(context: dict[str, Any], *, note_limit: int, max_retry: int) -> None:
    for tool in context.get("available_tools", []):
        if not isinstance(tool, dict):
            continue
        notes = str(tool.get("notes") or "")
        if len(notes) > note_limit:
            tool["notes"] = notes[:note_limit] + "..."
        retry = tool.get("retry_strategies")
        if isinstance(retry, list):
            tool["retry_strategies"] = retry[:max_retry]


def _hard_cap_context(context: dict[str, Any], *, token_budget: int) -> None:
    """Last-resort deterministic trim so the reported budget is trustworthy."""

    working = context.get("working_window") if isinstance(context.get("working_window"), dict) else context
    if isinstance(working, dict):
        _distill_tool_results(working, summary_limit=160, max_findings=2, max_artifacts=2)
        for limit in (8, 5, 3, 1, 0):
            _limit_list(working, ("available_tools",), limit)
            _limit_list(working, ("available_unregistered_tools",), max(0, min(limit, 4)))
            _limit_list(working, ("recent_observations",), max(0, min(limit, 3)))
            _limit_list(working, ("recent_failures",), max(0, min(limit, 2)))
            _limit_list(working, ("state", "candidates"), max(0, min(limit, 3)))
            _limit_list(working, ("state", "services"), max(0, min(limit, 4)))
            _limit_list(working, ("state", "hypotheses"), max(0, min(limit, 3)))
            _trim_nested_strings(working, text_limit=160)
            _trim_recap_detail(context, max_items=max(1, min(limit or 1, 3)), text_limit=120)
            if estimate_token_count(context) <= token_budget:
                return

    stable = context.get("stable_prefix")
    if isinstance(stable, dict):
        for limit in (8, 4, 2, 0):
            _limit_list(stable, ("available_tools",), limit)
            inventory = stable.get("tool_inventory")
            if isinstance(inventory, dict):
                for key in list(inventory):
                    value = inventory.get(key)
                    if isinstance(value, list):
                        inventory[key] = value[:limit]
            _trim_nested_strings(stable, text_limit=140)
            if estimate_token_count(context) <= token_budget:
                return

    _trim_nested_strings(context, text_limit=80)


def _trim_nested_strings(value: Any, *, text_limit: int) -> None:
    if isinstance(value, dict):
        for key, item in list(value.items()):
            if isinstance(item, str) and len(item) > text_limit:
                value[key] = item[:text_limit] + "\n...[hard-capped]"
            else:
                _trim_nested_strings(item, text_limit=text_limit)
    elif isinstance(value, list):
        for index, item in enumerate(list(value)):
            if isinstance(item, str) and len(item) > text_limit:
                value[index] = item[:text_limit] + "\n...[hard-capped]"
            else:
                _trim_nested_strings(item, text_limit=text_limit)


def _limit_list(context: dict[str, Any], path: tuple[str, ...], limit: int) -> None:
    current: Any = context
    for key in path[:-1]:
        if not isinstance(current, dict):
            return
        current = current.get(key)
    if not isinstance(current, dict):
        return
    key = path[-1]
    value = current.get(key)
    if isinstance(value, list) and len(value) > limit:
        current[key] = value[:limit]
