"""A Chinese string must not name one of the platform's own components in English.

The report-writer prompt already forbids internal identifiers and field names in the prose it
asks the model to write.  The platform's *own* Chinese strings were not held to it: measured
2026-09-21, a Chinese report carried the section title "Host Pentest Run" and the sentences
"Web Asset Intelligence Agent 发现的 URL…", "Host Agent 的 RCE、L4 和 L5 动作仍由 ScopeGuard、
PolicyEngine 与 Human Gate 控制。", and the console's audit view carried "Host Mission 已进入调度
队列，Agent Runtime 将自动激活并推进。".

Every one of those concepts has a name the console already uses ("主机深测智能体", "Web 资产智能体",
"人工确认", "运行时"), so the fix was to reuse it rather than print the component's class name.  This
guard is the mechanical half: any string that contains Chinese must not contain one of those
component names.  English strings are untouched -- an English report reads them as the product's
own terms.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SKIP_PARTS = frozenset({"node_modules", "dist", ".venv", "__pycache__"})

#: Component names that must not appear inside a Chinese string.  Each has a Chinese name the
#: product already uses; naming the class instead makes the reader decode the platform's internals.
BANNED_IN_CHINESE = (
    "Host Agent",
    "Host Pentest Agent",
    "Web Asset Intelligence Agent",
    "Agent Runtime",
    "ScopeGuard",
    "PolicyEngine",
    "Human Gate",
    "Host Mission",
    "Host run",
    "Host Pentest Run",
)
_CJK = re.compile(r"[\u4e00-\u9fff]")


def _offenders(root: Path = REPO_ROOT) -> list[str]:
    found: list[str] = []
    for path in (root / "services").rglob("*.py"):
        if SKIP_PARTS.intersection(path.parts):
            continue
        relative = path.relative_to(root).as_posix()
        for number, line in enumerate(
            path.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1
        ):
            if line.lstrip().startswith("#") or not _CJK.search(line):
                continue
            for token in BANNED_IN_CHINESE:
                if token in line:
                    found.append(f"{relative}:{number}: {token}")
    return found


def test_no_chinese_string_names_a_platform_component() -> None:
    offenders = _offenders()
    assert offenders == [], (
        "these Chinese strings name the platform's own components instead of using the product's "
        "existing Chinese name: " + "; ".join(offenders)
    )


def test_the_guard_is_not_vacuous(tmp_path: Path) -> None:
    planted = tmp_path / "services" / "control_plane" / "planted.py"
    planted.parent.mkdir(parents=True, exist_ok=True)
    planted.write_text(
        'MESSAGE = "系统已记录新的 Human Gate。"\nENGLISH = "A renewed Human Gate was recorded."\n',
        encoding="utf-8",
    )

    assert _offenders(tmp_path) == ["services/control_plane/planted.py:1: Human Gate"]
