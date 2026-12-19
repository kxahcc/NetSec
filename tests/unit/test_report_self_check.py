"""F9: the report writer checks its own draft against the numbered facts.

r21 published narrative text nobody could trace because the writer ran once with
no way to check itself.  The loop is bounded, structural (a paragraph must cite an
existing fact id), and never publishes a paragraph that stayed unbacked.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.report_self_check import (  # noqa: E402
    number_facts,
    parse_paragraphs,
    revise_narrative,
    validate_paragraphs,
)


FACTS = {
    "confirmed_count": 2,
    "candidate_count": 5,
    "highest_risk": "high",
    "top_findings": [{"title": "read back from the parameter", "target": "http://h/a?id=1"}],
    "empty": "",
}


def test_facts_are_numbered_and_empties_skipped() -> None:
    numbered = number_facts(FACTS)
    ids = [row["id"] for row in numbered]
    assert ids[0] == "F1" and len(ids) == len(set(ids))
    assert all(row["value"] for row in numbered)
    assert not any(row["label"] == "empty" for row in numbered)
    assert any(row["label"].startswith("top_findings") for row in numbered)


def test_validation_only_looks_at_structure() -> None:
    violations = validate_paragraphs(
        [
            {"text": "two confirmed", "fact_ids": ["F1"]},
            {"text": "unbacked claim", "fact_ids": []},
            {"text": "cites nothing real", "fact_ids": ["F99"]},
        ],
        ["F1", "F2"],
    )
    kinds = [row["kind"] for row in violations]
    assert kinds == ["unbacked_paragraph", "unknown_fact_id"]
    assert violations[0]["index"] == 1


def test_parse_tolerates_prose_around_the_json() -> None:
    raw = 'Here is the report:\n{"paragraphs": [{"text": "a", "fact_ids": ["F1"]}]}\nThanks.'
    assert parse_paragraphs(raw) == [{"text": "a", "fact_ids": ["F1"]}]
    assert parse_paragraphs("not json at all") == []


def test_a_bad_draft_is_fed_back_and_fixed() -> None:
    calls: list[str] = []

    def fake(prompt: str) -> str:
        calls.append(prompt)
        if len(calls) == 1:
            return json.dumps(
                {
                    "paragraphs": [
                        {"text": "two findings are confirmed", "fact_ids": ["F1"]},
                        {"text": "the target is definitely vulnerable", "fact_ids": []},
                    ]
                }
            )
        return json.dumps(
            {
                "paragraphs": [
                    {"text": "two findings are confirmed", "fact_ids": ["F1"]},
                    {"text": "five candidates remain", "fact_ids": ["F2"]},
                ]
            }
        )

    narrative, trace = revise_narrative(
        facts=FACTS, call_model=fake, response_language="en-US", report_kind="results"
    )
    assert len(calls) == 2, "one revision followed the violation"
    assert "paragraph 1" in calls[1] and "cites no fact id" in calls[1]
    assert "definitely vulnerable" not in narrative
    assert "five candidates remain" in narrative
    assert trace["revisions"] == 1 and trace["dropped_paragraphs"] == 0


def test_a_model_that_never_fixes_it_gets_the_paragraph_dropped() -> None:
    def stub(_prompt: str) -> str:
        return json.dumps(
            {
                "paragraphs": [
                    {"text": "supported line", "fact_ids": ["F1"]},
                    {"text": "unsupported line", "fact_ids": []},
                ]
            }
        )

    narrative, trace = revise_narrative(
        facts=FACTS, call_model=stub, response_language="en-US", report_kind="results"
    )
    assert trace["revisions"] == 2, "revisions are bounded"
    assert trace["dropped_paragraphs"] == 1
    assert "unsupported line" not in narrative
    assert "supported line" in narrative


def test_a_good_draft_passes_without_a_revision() -> None:
    calls: list[str] = []

    def fake(prompt: str) -> str:
        calls.append(prompt)
        return json.dumps({"paragraphs": [{"text": "ok", "fact_ids": ["F1"]}]})

    narrative, trace = revise_narrative(
        facts=FACTS, call_model=fake, response_language="zh-CN", report_kind="results"
    )
    assert narrative == "ok"
    # The narrative half of the trace is exactly this; the trace also carries the
    # row half (F5: finding_texts / dropped_finding_texts / conflicts_accepted),
    # which is asserted in tests/unit/test_report_finding_texts.py.
    assert {
        key: trace[key]
        for key in ("revisions", "violations", "dropped_paragraphs", "paragraphs")
    } == {"revisions": 0, "violations": [], "dropped_paragraphs": 0, "paragraphs": 1}
    assert len(calls) == 1


def test_a_paragraph_that_prints_a_platform_fact_key_is_sent_back() -> None:
    """The keys are the platform's names for its facts, not report text.

    Measured 2026-09-19 (r23): the writer was handed `host_run_count: 1` and copied the key
    into a Chinese narrative -- "共完成 1 个主机运行（host_run_count=1，completed_host_run_count=1）"
    -- and "confirmed_rows_vs_ledger 判定为 consistent=true".  Nothing in the product objected;
    an operator reading the report found it.
    """

    from netsec_control_plane.report_self_check import number_facts, validate_paragraphs

    facts = {
        "confirmed_count": 4,
        "host_run_count": 1,
        "confirmed_rows_vs_ledger": {"confirmed_row_count": 4, "consistent": True},
    }
    numbered = number_facts(facts, language="zh-CN")
    keys = tuple(str(item["key"]) for item in numbered)

    violations = validate_paragraphs(
        [
            {
                "text": "本次评估共完成 1 个主机运行（host_run_count=1），确认发现 4 项。",
                "fact_ids": [numbered[0]["id"]],
            }
        ],
        [item["id"] for item in numbered],
        platform_keys=keys,
    )

    assert [row["kind"] for row in violations] == ["platform_key_in_prose"]
    assert "host_run_count" in violations[0]["detail"]


def test_the_writer_sees_words_instead_of_keys() -> None:
    from netsec_control_plane.report_self_check import number_facts

    zh = {item["key"]: item["label"] for item in number_facts({"host_run_count": 1}, language="zh-CN")}
    en = {item["key"]: item["label"] for item in number_facts({"host_run_count": 1}, language="en-US")}

    assert zh["host_run_count"] == "主机运行总数"
    assert en["host_run_count"] == "host runs"


def test_prose_without_keys_is_not_flagged() -> None:
    from netsec_control_plane.report_self_check import number_facts, validate_paragraphs

    numbered = number_facts({"confirmed_count": 4}, language="zh-CN")
    violations = validate_paragraphs(
        [{"text": "确认发现数为 4 项，全部绑定到目标与证据。", "fact_ids": [numbered[0]["id"]]}],
        [item["id"] for item in numbered],
        platform_keys=tuple(str(item["key"]) for item in numbered),
    )

    assert violations == []


def test_the_report_provenance_names_the_model_not_the_provider_id() -> None:
    """`deepseek_official/deepseek-flash` is machine vocabulary; the reader gets the model.

    The console maps provider ids to display names (`product/model-route.ts`) and the report's
    metrics keep the id for an audit, so the markdown line does not need to carry it.  Found
    while reading /app/reports in a browser on 2026-09-20.
    """

    from netsec_control_plane.reporting import _report_model_label

    assert _report_model_label({"model_provider": "deepseek_official", "model": "deepseek-flash"}) == "deepseek-flash"
    # No model recorded: the provider's own token, de-underscored (the console's fallback).
    assert _report_model_label({"model_provider": "openai_compatible", "model": ""}) == "openai compatible"
    assert _report_model_label({}) == ""


def test_the_writer_loop_sends_a_key_printing_paragraph_back_and_publishes_the_clean_one() -> None:
    """The whole loop, not just the validator: a bad draft is revised, not published.

    The r23 report was written before this rule existed, so its stored narrative still reads
    「共完成 1 个主机运行（host_run_count=1…）」.  Regenerating that document would overwrite a
    baseline run's report, so the code path is pinned here instead: a scripted writer that
    prints a key first gets its paragraph sent back with the reason, and the clean answer is
    what gets published.
    """

    from netsec_control_plane.report_self_check import revise_report

    facts = {"confirmed_count": 4, "host_run_count": 1}
    prompts: list[str] = []

    def scripted(prompt: str) -> str:
        prompts.append(prompt)
        if len(prompts) == 1:
            return (
                '{"paragraphs": [{"text": "共完成 1 个主机运行（host_run_count=1），确认发现 4 项。", '
                '"fact_ids": ["F1"]}], "finding_texts": []}'
            )
        return (
            '{"paragraphs": [{"text": "本次评估覆盖 1 个主机运行，确认发现 4 项。", '
            '"fact_ids": ["F1"]}], "finding_texts": []}'
        )

    draft = revise_report(
        facts=facts,
        call_model=scripted,
        response_language="zh-CN",
        report_kind="results",
        finding_batch=(),
    )

    assert len(prompts) == 2, "the first draft must be sent back once"
    assert "host_run_count" in prompts[1], "the revision prompt has to name the key problem"
    assert "host_run_count" not in draft.narrative
    assert "1 个主机运行" in draft.narrative
    assert draft.trace["revisions"] == 1
