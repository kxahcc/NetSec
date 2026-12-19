from __future__ import annotations

from typing import Literal


ResponseLanguage = Literal["zh-CN", "en-US"]

SUPPORTED_RESPONSE_LANGUAGES: tuple[ResponseLanguage, ...] = ("zh-CN", "en-US")


def normalize_response_language(value: str | None, *, default: ResponseLanguage = "en-US") -> ResponseLanguage:
    """Normalize a UI/operator language preference into a stable Agent contract value."""

    normalized = (value or "").strip().lower().replace("_", "-")
    if normalized in {"zh", "zh-cn", "cn", "chinese", "中文", "简体中文"}:
        return "zh-CN"
    if normalized in {"en", "en-us", "english", "us", "英文"}:
        return "en-US"
    return default


def response_language_label(language: str | None) -> str:
    resolved = normalize_response_language(language)
    if resolved == "zh-CN":
        return "简体中文"
    return "English"


def response_language_instruction(language: str | None) -> str:
    """Instruction injected into LLM-facing prompts and report builders."""

    resolved = normalize_response_language(language)
    if resolved == "zh-CN":
        return (
            "Use Simplified Chinese for user-facing explanations, intermediate Agent summaries, decision rationales, "
            "report narrative, remediation guidance and operator questions. Keep technical identifiers, tool names, "
            "CVE/CWE/ATT&CK IDs, commands, asset values, ports, evidence IDs and schema fields in their original form."
        )
    return (
        "Use English for user-facing explanations, intermediate Agent summaries, decision rationales, report narrative, "
        "remediation guidance and operator questions. Keep technical identifiers, tool names, CVE/CWE/ATT&CK IDs, "
        "commands, asset values, ports, evidence IDs and schema fields in their original form."
    )
