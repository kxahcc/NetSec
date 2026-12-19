"""A sentence the reader sees must not carry the platform's own identifier.

Red line: internal ids do not go into user-visible text.  The platform already writes that
rule into the report-writer prompt ("禁止写 ... reportdoc_、rpt_、finding_id、evidence_id ..."),
and it is the same rule the console follows for its own cells (an id lives behind a tooltip or
inside ``<code>``).  A *status sentence* escaped it: measured 2026-09-21, the session cockpit
printed a Chinese line reading

    Host 报告/恢复汇总：报告 rpt_c2f65587fa9c3eb2，检查点 27，证据引用 16。

The sentence came from the control plane (``app.py``: ``f"Host report/recovery summarized
report={report.report_id}, …"``), and the console only translated the words around the id.

Some summaries legitimately carry an identifier, because their reader is the *model*, not a
person: a browser session id it must pass back, an intruder run id in the advice it gets.
Those are listed below.  The list is closed -- a new site fails this check until somebody
writes down which of the two it is, and a site that decides it is user-facing prose gets
fixed instead of listed.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SKIP_PARTS = frozenset({"node_modules", "dist", ".venv", "__pycache__"})
_FROM_TESTS = "tests/guard/test_a_status_sentence_does_not_carry_an_identifier.py"

#: ``summary=f"…"``, ``next_action="…"``, and the parenthesised form a long sentence is
#: written in (``summary=(\n    f"…"``), which is the shape the defect actually had -- a
#: line-by-line scan missed it, so the pattern spans the parenthesis instead.
#: A long sentence is written as ``summary=(`` then a comment then ``f"…"``, so the gap has to
#: allow both the parenthesis and prose.  Comments are blanked first (see ``_without_comments``)
#: so that gap cannot swallow somebody else's code.
_SENTENCE = re.compile(
    r'(?P<field>summary|next_action)=\(?[ \t\r\n]{0,400}?(?P<f>f)?(?P<quote>")(?P<body>(?:\\.|[^"\\\n])*)(?P=quote)'
)
_IDENTIFIER = re.compile(
    r"\{[^}]*\b(?P<name>report_id|report_document_id|evidence_id|task_id|finding_id"
    r"|session_id|run_id|mission_id|conversation_id|graph_run_id|checkpoint_id)\b[^}]*\}",
    re.I,
)

#: ``<path>:<field> <literal>`` -> why the identifier is there.  ``model`` means the sentence
#: is an observation handed to the model (or to a machine reader), not prose for a person.
TRIAGED: dict[str, str] = {
    "services/control_plane/netsec_control_plane/route_engagements_web_traffic.py:summary intruder {completed.run_id} insertion_point={request.insertion_point}": "model",
    "services/control_plane/netsec_legacy_v2_runtime/runner_tool_mixins.py:summary Browser session created: {response.get('session_id')}": "model",
    "services/control_plane/netsec_legacy_v2_runtime/runner_tool_mixins.py:summary Browser session {session_id} marked challenge-solved.": "model",
    "services/control_plane/netsec_legacy_v2_runtime/host_scheduler.py:next_action inspect_host_run_recovery:{run_id}": "machine_code",
}
_BUCKETS = frozenset({"model", "machine_code"})


def _without_comments(source: str) -> str:
    """The source with ``#`` comments blanked, keeping every offset and line ending."""

    out: list[str] = []
    for line in source.splitlines(keepends=True):
        quote = ""
        cut = len(line)
        for index, char in enumerate(line):
            if quote:
                if char == "\\":
                    continue
                if char == quote:
                    quote = ""
                continue
            if char in "\"'":
                quote = char
                continue
            if char == "#":
                cut = index
                break
        out.append(line[:cut] + "\n" if cut < len(line) else line)
    return "".join(out)


def _sites(root: Path = REPO_ROOT) -> set[str]:
    found: set[str] = set()
    scan_paths = [
        *(root / "services").rglob("*.py"),
        *(root / "tests" / "fixtures" / "netsec_legacy_v2_runtime").rglob("*.py"),
    ]
    for path in scan_paths:
        if SKIP_PARTS.intersection(path.parts):
            continue
        relative = path.relative_to(root).as_posix()
        if relative.startswith("tests/fixtures/netsec_legacy_v2_runtime/"):
            relative = "services/control_plane/netsec_legacy_v2_runtime/" + relative.removeprefix(
                "tests/fixtures/netsec_legacy_v2_runtime/"
            )
        if relative == _FROM_TESTS:
            continue
        try:
            source = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for match in _SENTENCE.finditer(_without_comments(source)):
            if match.group("f") != "f":
                continue
            if _IDENTIFIER.search(match.group("body")) is None:
                continue
            found.add(f"{relative}:{match.group('field')} {match.group('body')}")
    return found


def test_no_new_status_sentence_carries_an_identifier() -> None:
    added = sorted(_sites() - set(TRIAGED))
    assert added == [], (
        "these status sentences interpolate an internal identifier: say whether the sentence's "
        "reader is the model (then add it to TRIAGED with the reason) or a person (then keep "
        "the id out of the sentence and put it where it belongs): " + "; ".join(added)
    )


def test_the_list_has_not_drifted_into_a_stale_superset() -> None:
    missing = sorted(set(TRIAGED) - _sites())
    assert missing == [], (
        "these known sites no longer exist -- remove them from the list so it keeps meaning "
        "something: " + "; ".join(missing)
    )


def test_every_entry_says_why_the_identifier_is_there() -> None:
    unknown = sorted(bucket for bucket in set(TRIAGED.values()) if bucket not in _BUCKETS)
    assert unknown == [], "a bucket has to be one of " + ", ".join(sorted(_BUCKETS))


def test_the_guard_is_not_vacuous(tmp_path: Path) -> None:
    planted = tmp_path / "services" / "control_plane" / "planted.py"
    planted.parent.mkdir(parents=True, exist_ok=True)
    planted.write_text(
        'def f(report):\n    return report_event(summary=f"summarized report={report.report_id}.")\n',
        encoding="utf-8",
    )

    assert _sites(tmp_path) == {
        "services/control_plane/planted.py:summary summarized report={report.report_id}."
    }
