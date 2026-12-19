"""One parser and contract for operator objective scoping.

An objective is not merely prompt text.  It decides which channels may execute,
which specialist tools are visible, which proof rows must satisfy the strict
contract, and which obligations belong to the completion denominator.  Keeping
those decisions in six independent text parsers is how a targeted SQLi run kept
executing XSS/CSRF validators and then failed to close on unrelated obligations.
"""

from __future__ import annotations

import re
import json
from dataclasses import dataclass, replace
from typing import Any, Mapping, Sequence

from .class_vocabulary import class_alias


CATEGORY_TOKENS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("sql_injection", ("sqli", "sql injection", "sql 注入", "sql注入")),
    (
        "command_injection",
        (
            "command injection",
            "command execution",
            "code execution",
            "rce",
            "命令注入",
            "命令执行",
        ),
    ),
    ("xss", ("xss", "cross-site scripting", "跨站脚本", "跨站脚本攻击")),
    (
        "path_traversal",
        ("file inclusion", "lfi", "path traversal", "文件包含", "路径遍历", "目录遍历"),
    ),
    (
        "file_upload",
        ("file upload", "arbitrary file upload", "文件上传", "上传漏洞"),
    ),
    (
        "auth",
        (
            "auth",
            "authentication",
            "default credential",
            "weak credential",
            "credential attack",
            "credential brute force",
            "credential stuffing",
            "login vulnerability",
            "session fixation",
            "session hijack",
            "session management",
            "认证",
            "登录漏洞",
            "凭据",
            "弱口令",
            "默认口令",
        ),
    ),
    ("csrf", ("csrf",)),
    (
        "access_control",
        ("access control", "idor", "authorization", "访问控制", "越权", "权限绕过"),
    ),
)

_NEGATIVE_MARKERS = (
    "do not",
    "don't",
    "avoid",
    "not a vulnerability objective",
    "not a vulnerability class",
    "unrelated class",
    "unrelated classes",
    "other vulnerability class",
    "other vulnerability classes",
    "不测试",
    "不要测试",
    "避免",
    "不是漏洞",
    "非漏洞",
    "无关",
)

_PREREQUISITE_MARKERS = (
    "prerequisite",
    "precondition",
    "前置",
    "先决",
)

# Category words are ordinary nouns too: "the Host/Web target session",
# "the /upload/ endpoint" and "the login page" describe observed surface, not
# an operator demand to test a vulnerability class.  Free-text objectives only
# become an explicit scope contract when the same clause also states the
# requested action.  A shell route, page, or context label must stay context.
_CATEGORY_SCOPE_MARKERS = (
    "test",
    "tests",
    "testing",
    "prove",
    "proving",
    "verify",
    "verification",
    "validate",
    "validation",
    "assess",
    "assessment",
    "check",
    "checking",
    "cover",
    "coverage",
    "focus",
    "targeted",
    "find",
    "finding",
    "look for",
    "scan for",
    "in scope",
    "out of scope",
    "include",
    "exclude",
    "excluded",
    "only",
    "objective",
    "goal",
    "demonstrate",
    *_NEGATIVE_MARKERS,
    *_PREREQUISITE_MARKERS,
    "测试",
    "验证",
    "证明",
    "覆盖",
    "检查",
    "评估",
    "检测",
    "排查",
    "目标",
    "范围",
    "只",
    "仅",
    "排除",
    "不含",
    "前置",
    "先决",
)


def _sentences(text: str) -> list[str]:
    return [part.strip() for part in re.split(r"[.!?;。；\n]", text) if part.strip()]


def _clauses(sentence: str) -> list[str]:
    clauses: list[str] = []
    for part in re.split(r"[,，]", sentence):
        pieces = re.split(
            r"\s+(?:and|but)\s+(do\s+not|don't|avoid)\s+",
            part,
            flags=re.IGNORECASE,
        )
        if len(pieces) == 3:
            clauses.extend((pieces[0], f"{pieces[1]} {pieces[2]}"))
        else:
            clauses.append(part)
    return [clause.strip() for clause in clauses if clause.strip()]


def _category_scope_statement(clause: str) -> bool:
    low = clause.lower()
    return any(
        marker in low
        if not marker.isascii()
        else re.search(rf"(?<![a-z]){re.escape(marker)}(?![a-z])", low)
        for marker in _CATEGORY_SCOPE_MARKERS
    )


def _categories(clause: str, *, inherited_scope: bool = False) -> set[str]:
    if not inherited_scope and not _category_scope_statement(clause):
        return set()
    low = clause.lower()
    return {
        category
        for category, tokens in CATEGORY_TOKENS
        if any(re.search(rf"\b{re.escape(token)}(?:s|es)?\b", low) for token in tokens)
    }


def _category_values(value: Any) -> set[str]:
    if value is None:
        return set()
    if isinstance(value, str):
        values: Sequence[Any] = (value,)
    elif isinstance(value, Mapping):
        values = tuple(value.keys())
    elif isinstance(value, Sequence):
        values = value
    else:
        values = (value,)
    return {
        class_alias(str(item).strip())
        for item in values
        if str(item).strip()
    }


@dataclass(frozen=True)
class ObjectiveScope:
    """The objective contract derived once from operator text."""

    raw: str = ""
    required_categories: frozenset[str] = frozenset()
    prerequisite_categories: frozenset[str] = frozenset()
    excluded_categories: frozenset[str] = frozenset()
    structured: bool = False

    @property
    def explicit(self) -> bool:
        return bool(self.required_categories)

    @property
    def execution_categories(self) -> frozenset[str] | None:
        """Categories allowed to execute; ``None`` means the general catalog."""

        if not self.explicit:
            return None
        return frozenset(
            class_alias(category)
            for category in self.required_categories | self.prerequisite_categories
        )

    @property
    def completion_categories(self) -> frozenset[str] | None:
        """Categories that count toward completion; ``None`` means general."""

        if not self.explicit:
            return None
        return frozenset(
            class_alias(category) for category in self.required_categories
        )

    def allows_execution(self, category: Any) -> bool:
        value = class_alias(category)
        if value in {class_alias(item) for item in self.excluded_categories}:
            return False
        allowed = self.execution_categories
        return allowed is None or value in allowed

    def allows_completion(self, category: Any) -> bool:
        value = class_alias(category)
        if value in {class_alias(item) for item in self.excluded_categories}:
            return False
        allowed = self.completion_categories
        return allowed is None or value in allowed

    def to_payload(self) -> dict[str, Any]:
        return {
            "schema_version": "netsec.objective_scope/1",
            "raw": self.raw,
            "explicit": self.explicit,
            "required_categories": sorted(
                class_alias(item) for item in self.required_categories
            ),
            "prerequisite_categories": sorted(
                class_alias(item) for item in self.prerequisite_categories
            ),
            "excluded_categories": sorted(
                class_alias(item) for item in self.excluded_categories
            ),
            "execution_categories": (
                sorted(self.execution_categories)
                if self.execution_categories is not None
                else []
            ),
            "completion_categories": (
                sorted(self.completion_categories)
                if self.completion_categories is not None
                else []
            ),
            "structured": self.structured,
        }

    @classmethod
    def parse(cls, value: Any) -> ObjectiveScope:
        if isinstance(value, Mapping):
            return cls._from_structured(value)
        if isinstance(value, Sequence) and not isinstance(
            value, (str, bytes, bytearray)
        ):
            return cls._from_structured({"required_categories": list(value)})
        if isinstance(value, str):
            stripped = value.strip()
            if stripped.startswith(("{", "[")):
                try:
                    decoded = json.loads(stripped)
                except json.JSONDecodeError:
                    pass
                else:
                    if isinstance(decoded, Mapping):
                        return cls._from_structured(decoded)
                    if isinstance(decoded, list):
                        return cls._from_structured(
                            {"required_categories": decoded}
                        )

        text = " ".join(str(value or "").strip().split())
        if not text:
            return cls()

        required: set[str] = set()
        prerequisite: set[str] = set()
        excluded: set[str] = set()
        for sentence in _sentences(text.lower()):
            negative = False
            for clause in _clauses(sentence):
                categories = _categories(clause, inherited_scope=negative)
                if not categories:
                    continue
                if any(marker in clause for marker in _PREREQUISITE_MARKERS):
                    prerequisite.update(categories)
                    continue
                if any(marker in clause for marker in _NEGATIVE_MARKERS):
                    negative = True
                    excluded.update(categories)
                    continue
                if negative:
                    excluded.update(categories)
                    continue
                required.update(categories)

        # A negative-only objective is a general run with exclusions, not an empty
        # proof target.  Closing on "no required class" would make an unworked run
        # look successful.
        if not required:
            prerequisite.clear()

        return cls(
            raw=text,
            required_categories=frozenset(required),
            prerequisite_categories=frozenset(prerequisite - excluded),
            excluded_categories=frozenset(excluded),
        )

    @classmethod
    def _from_structured(cls, value: Mapping[str, Any]) -> ObjectiveScope:
        required = _category_values(
            value.get("required_categories")
            or value.get("required_classes")
            or value.get("categories")
            or value.get("classes")
        )
        prerequisite = _category_values(
            value.get("prerequisite_categories")
            or value.get("prerequisite_classes")
            or value.get("prerequisites")
        )
        excluded = _category_values(
            value.get("excluded_categories")
            or value.get("excluded_classes")
            or value.get("excluded")
        )
        prerequisite -= excluded
        raw = " ".join(
            str(value.get("raw") or value.get("objective") or "").strip().split()
        )
        if not required:
            prerequisite.clear()
        return cls(
            raw=raw,
            required_categories=frozenset(required),
            prerequisite_categories=frozenset(prerequisite),
            excluded_categories=frozenset(excluded),
            structured=True,
        )

def scope_obligation_ledger(ledger: Any, scope: ObjectiveScope) -> Any:
    """Return the completion ledger for this objective, without losing audit.

    Prerequisites are removed from the completion denominator (they establish
    access, they are not the proof objective).  Explicitly out-of-scope records
    become terminal ``not_attempted`` with an operator-objective reason rather
    than silently disappearing.  A general objective keeps every non-excluded
    record.
    """

    if not scope.raw and not scope.explicit:
        return ledger

    from .obligations import STATUS_NOT_ATTEMPTED

    records: dict[str, Any] = {}
    prerequisite = {
        class_alias(category) for category in scope.prerequisite_categories
    }
    for obligation_id, record in dict(getattr(ledger, "records", {}) or {}).items():
        key = getattr(record, "key", None)
        category = class_alias(getattr(key, "claim_class", "") or "")
        if category in prerequisite and scope.explicit:
            continue
        if scope.allows_completion(category):
            records[obligation_id] = record
            continue
        records[obligation_id] = replace(
            record,
            status=STATUS_NOT_ATTEMPTED,
            missing=(),
            reason=f"objective_out_of_scope:{category}",
            retry_open=False,
            origin="objective_scope",
            decided_by="operator_objective",
        )
    return type(ledger)(records=records)


@dataclass(frozen=True)
class ObjectiveOutcome:
    """Whether the operator's proof objective was achieved, not merely finished."""

    status: str
    required_categories: frozenset[str]
    accepted_by_category: dict[str, int]
    open_by_category: dict[str, int]
    terminal_by_category: dict[str, int]

    def to_payload(self) -> dict[str, Any]:
        return {
            "schema_version": "netsec.objective_outcome/1",
            "status": self.status,
            "required_categories": sorted(self.required_categories),
            "accepted_by_category": dict(self.accepted_by_category),
            "open_by_category": dict(self.open_by_category),
            "terminal_by_category": dict(self.terminal_by_category),
        }


def evaluate_objective_outcome(ledger: Any, scope: ObjectiveScope) -> ObjectiveOutcome:
    """Evaluate the proof objective against the scoped obligation ledger.

    ``achieved`` requires an accepted class conclusion in every required
    category.  A terminal but unaccepted ledger is ``not_achieved``; open work
    is ``inconclusive``.  This is deliberately separate from Host execution
    status: a run can finish honestly without proving what the operator asked
    it to prove.
    """

    if not scope.explicit:
        return ObjectiveOutcome(
            status="general",
            required_categories=frozenset(),
            accepted_by_category={},
            open_by_category={},
            terminal_by_category={},
        )

    from .obligations import STATUS_ACCEPTED, is_surface_fact_class

    scoped = scope_obligation_ledger(ledger, scope)
    accepted: dict[str, int] = {}
    open_counts: dict[str, int] = {}
    terminal: dict[str, int] = {}
    for record in dict(getattr(scoped, "records", {}) or {}).values():
        key = getattr(record, "key", None)
        category = class_alias(getattr(key, "claim_class", "") or "")
        if category not in scope.completion_categories:
            continue
        if getattr(record, "terminal", False):
            terminal[category] = terminal.get(category, 0) + 1
        else:
            open_counts[category] = open_counts.get(category, 0) + 1
        if (
            str(getattr(record, "status", "") or "") == STATUS_ACCEPTED
            and not is_surface_fact_class(category)
        ):
            accepted[category] = accepted.get(category, 0) + 1

    if open_counts:
        status = "inconclusive"
    elif all(accepted.get(category, 0) > 0 for category in scope.completion_categories):
        status = "achieved"
    else:
        status = "not_achieved"
    return ObjectiveOutcome(
        status=status,
        required_categories=frozenset(scope.completion_categories or ()),
        accepted_by_category=accepted,
        open_by_category=open_counts,
        terminal_by_category=terminal,
    )
