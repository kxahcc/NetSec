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
    assert "覆盖读数" in zh and "5 个未被请求" in zh and "12 个漏洞类别中有 5 个" in zh

    en = _summary(language="en-US", coverage=coverage)
    assert "Coverage:" in en and "5 discovered endpoint(s) were never requested" in en
    assert "5 of 12 vulnerability class(es)" in en


def test_a_complete_run_says_zero_instead_of_staying_silent() -> None:
    text = _summary(language="zh-CN", coverage={})
    assert "覆盖读数" in text and "0 个未被请求" in text


def test_the_report_really_passes_its_coverage_to_the_summary() -> None:
    """Wiring pin, same shape as the authorship readout's: the helper is useless unattached."""

    import inspect

    from netsec_control_plane import reporting

    source = inspect.getsource(reporting.build_engagement_report)
    assert "coverage=metrics" in source, (
        "build_engagement_report stopped handing its coverage metrics to the summary, so the "
        "summary cannot name what the run did not reach"
    )
