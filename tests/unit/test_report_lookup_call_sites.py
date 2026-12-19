"""Guard for call sites of helpers that require an explicit store.

`GET /reports/{report_id}` returned 500 in the running system:

    TypeError: _report_snapshot_by_id() missing 1 required keyword-only
    argument: 'active_store'

The helper had been converted to take the store explicitly, and two call sites
in route_reports.py were not updated. Nothing caught it because no unit test
loads a persisted report through that route -- it only surfaced when the report
page was opened in a browser and the document fetch 500'd.
"""

from __future__ import annotations

import re
from pathlib import Path

CONTROL_PLANE = Path(__file__).resolve().parents[2] / "services" / "control_plane" / "netsec_control_plane"

# helper name -> the keyword argument its call sites must pass
REQUIRED_KEYWORD_CALLS = {"_report_snapshot_by_id": "active_store"}


def test_store_dependent_helpers_are_called_with_their_store() -> None:
    def _call_arguments(text: str, open_paren: int) -> str:
        """Return the arguments of the call whose '(' is at ``open_paren``.

        A plain ``\\([^)]*\\)`` match truncates on nested calls such as
        ``helper(unquote(x), active_store=store)``, which made this guard report a
        false positive on a call site that was in fact correct.
        """

        depth = 0
        for index in range(open_paren, len(text)):
            character = text[index]
            if character == "(":
                depth += 1
            elif character == ")":
                depth -= 1
                if depth == 0:
                    return text[open_paren + 1 : index]
        return ""

    offenders: list[str] = []
    for path in sorted(CONTROL_PLANE.glob("*.py")):
        text = path.read_text(encoding="utf-8-sig")
        for helper, keyword in REQUIRED_KEYWORD_CALLS.items():
            for match in re.finditer(rf"(?<!def ){re.escape(helper)}\(", text):
                arguments = _call_arguments(text, text.index("(", match.start()))
                if f"{keyword}=" in arguments:
                    continue
                line = text[: match.start()].count("\n") + 1
                offenders.append(f"{path.name}:{line}: {helper}(...) without {keyword}=")

    assert not offenders, "call sites missing a required store argument:\n" + "\n".join(offenders)
