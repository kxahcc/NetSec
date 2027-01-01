from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable


RULE_TEXT_FIELDS = (
    "rule_id",
    "owner_capability_pack",
    "domain",
    "intent_title_template",
    "intent_hypothesis_template",
    "provenance",
)


def _iter_text_values(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _iter_text_values(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _iter_text_values(item)


def violations(
    manifest: dict[str, Any],
) -> list[str]:
    forbidden_identifiers = tuple(
        str(item).casefold()
        for item in manifest.get("forbidden_benchmark_identifiers", ())
        if str(item).strip()
    )
    forbidden_answers = tuple(
        str(item)
        for item in manifest.get("forbidden_hidden_answer_literals", ())
        if str(item)
    )
    found: list[str] = []
    for rule in manifest.get("rules", ()):
        if not isinstance(rule, dict):
            found.append("rule is not an object")
            continue
        texts = list(
            _iter_text_values({key: rule.get(key) for key in RULE_TEXT_FIELDS})
        )
        for text in texts:
            lowered = text.casefold()
            for identifier in forbidden_identifiers:
                if identifier in lowered:
                    found.append(f"benchmark identifier leaked: {identifier}")
            for answer in forbidden_answers:
                if answer in text:
                    found.append("hidden answer literal leaked")
    return sorted(set(found))


def load_manifest(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))
