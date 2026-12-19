"""F90: every finding row is described by the model, not just the first eight.

The external review (2026-09-17) found ``REPORT_WRITER_FINDING_LIMIT = 8`` used
as a *ceiling*: rows 9..n existed in the report but their prose fell back to the
platform's templates, which is exactly the "report looks assembled by rules"
shape the writer model was introduced to remove.  The ask is now batched; these
tests pin that batching covers every row and that a batch call only asks for the
rows it was given while keeping the numbered-facts block identical.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.app import (  # noqa: E402
    REPORT_WRITER_FINDING_LIMIT,
    _report_writer_batches,
)
from netsec_control_plane.report_self_check import revise_report  # noqa: E402


def _finding(index: int) -> dict:
    return {
        "finding_id": f"finding-{index}",
        "target": f"http://h/item?id={index}",
        "method": "GET",
        "class_declared": "sqli",
        "cwe_declared": "CWE-89",
        "severity_declared": "high",
        "evidence_ids": [f"ev_tool_{index}"],
    }


def test_fifteen_rows_are_split_into_batches_that_cover_all_of_them() -> None:
    findings = tuple(_finding(index) for index in range(1, 16))
    batches = _report_writer_batches(findings)
    assert len(batches) == 2, "8 + 7 for 15 rows"
    assert all(len(batch) <= REPORT_WRITER_FINDING_LIMIT for batch in batches)
    offered = [row["finding_id"] for batch in batches for row in batch]
    assert offered == [row["finding_id"] for row in findings]


def test_a_report_with_no_findings_still_gets_one_call() -> None:
    assert _report_writer_batches(()) == [()]


def test_every_row_reaches_the_writer_across_batches() -> None:
    """The real guarantee: union of batch answers == every finding id."""

    findings = tuple(_finding(index) for index in range(1, 16))
    facts = {
        "target_label": "eng-1",
        "confirmed_count": len(findings),
        "highest_risk": "high",
        "findings": findings,
    }
    prompts: list[str] = []

    def _model_for(batch_ids: set[str]):
        def _model(prompt: str) -> str:
            prompts.append(prompt)
            return json.dumps(
                {
                    # One supported paragraph (the narrative is written in the
                    # first call only); the row half describes exactly the rows
                    # this batch was given.
                    "paragraphs": [{"text": "本目标共有若干确认发现。", "fact_ids": ["F1"]}],
                    "finding_texts": [
                        {
                            "finding_id": finding_id,
                            "title": f"发现 {finding_id}",
                            "class": "SQL 注入",
                            "severity": "high",
                            "description": "该参数可注入。",
                        }
                        for finding_id in sorted(batch_ids)
                    ],
                },
                ensure_ascii=False,
            )

        return _model

    merged: dict[str, dict[str, str]] = {}
    for batch in _report_writer_batches(findings):
        draft = revise_report(
            facts=facts,
            call_model=_model_for({row["finding_id"] for row in batch}),
            response_language="zh-CN",
            report_kind="pentest",
            finding_batch=batch,
        )
        merged.update(draft.finding_texts)

    assert set(merged) == {row["finding_id"] for row in findings}
    assert len(prompts) == 2
    # The second batch was asked for its own rows only...
    first_batch_ids, second_batch_ids = (
        {row["finding_id"] for row in batch}
        for batch in _report_writer_batches(findings)
    )
    assert _rows_asked_for(prompts[0]) == first_batch_ids
    assert _rows_asked_for(prompts[1]) == second_batch_ids
    # ...while the numbered facts block stayed the same across calls, which is
    # what keeps the prompt prefix cacheable.
    assert (
        prompts[0].split("Findings you must describe", 1)[0]
        == prompts[1].split("Findings you must describe", 1)[0]
    )


def _rows_asked_for(prompt: str) -> set[str]:
    """The finding ids in the prompt's 'findings you must describe' list."""

    tail = prompt.split("Findings you must describe", 1)[1]
    return {
        line.split("finding_id=", 1)[1].split(",", 1)[0].strip()
        for line in tail.splitlines()
        if line.strip().startswith("- finding_id=")
    }
