"""A report summary states what the run did not reach, in the run's language.

Measured on the fourth acceptance run (2026-09-21): the summary opened with "0 open agent
action(s) for repair, retry, approval or recovery" while 155 obligations were undecided and 5
discovered endpoints had never been requested -- a reader takes that line as "clean".  The
coverage numbers were already in the report's own metrics; they now travel with the summary.
"""

from __future__ import annotations

from netsec_control_plane.reporting import _executive_summary


def _summary(*, language: str, coverage: dict | None) -> str:
    return _executive_summary(
        assets=(),
        assessment=None,
        host_runs=(),
        host_evidence_syncs=(),
        agent_actions=(),
        flow={"current_phase": "host_run_review"},
        response_language=language,
        coverage=coverage,
    )


def test_the_summary_names_the_endpoints_and_classes_it_did_not_reach() -> None:
    coverage = {
        "endpoint_unprobed_count": 5,
        "class_coverage_class_count": 12,
        "class_coverage_without_any_claim": 5,
    }

    zh = _summary(language="zh-CN", coverage=coverage)
    assert "覆盖读数" in zh
    assert "5 个已发现端点尚未访问" in zh
    assert "0 个端点尚未完成带依据的 surface review" in zh
    assert "12 个结构建议类别中有 5 个" in zh
    assert "不是强制类别矩阵" in zh

    en = _summary(language="en-US", coverage=coverage)
    assert "Coverage:" in en
    assert "5 discovered endpoint(s) remain unvisited" in en
    assert "0 endpoint(s) still lack an evidence-backed surface review" in en
    assert "5 of 12 structural class suggestion(s)" in en
    assert "not a mandatory class matrix" in en


def test_a_complete_run_says_zero_instead_of_staying_silent() -> None:
    text = _summary(language="zh-CN", coverage={})
    assert "覆盖读数" in text
    assert "0 个已发现端点尚未访问" in text
    assert "0 个端点尚未完成带依据的 surface review" in text


def test_canonical_surface_debt_wins_over_legacy_unlabelled_endpoint_count() -> None:
    text = _summary(
        language="en-US",
        coverage={
            "endpoint_unvisited_count": 1,
            "endpoint_unresolved_count": 38,
            "domain_surface_review_debt_count": 0,
            "class_coverage_class_count": 6,
            "class_coverage_without_any_claim": 0,
        },
    )

    assert "38 endpoint(s) still lack" not in text
    assert "0 endpoint(s) still lack an evidence-backed surface review" in text


def test_the_report_really_passes_its_coverage_to_the_summary() -> None:
    """Wiring pin, same shape as the authorship readout's: the helper is useless unattached."""

    import inspect

    from netsec_control_plane import reporting

    source = inspect.getsource(reporting.build_engagement_report)
    assert "coverage=metrics" in source, (
        "build_engagement_report stopped handing its coverage metrics to the summary, so the "
        "summary cannot name what the run did not reach"
    )
