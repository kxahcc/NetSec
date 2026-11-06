"""Input-point coverage read model (design review 03 §4.3)."""

from __future__ import annotations

from netsec_control_plane.input_coverage import build_input_coverage


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload


def test_discovered_parameters_without_a_request_are_untested() -> None:
    events = (
        # A crawled URL is a discovery, not proof that a value was supplied.
        _Event("agent_runtime.tool_loop_turn_recorded", {"observed_urls": ["http://h/item?id=1&name=x"]}),
        _Event(
            "agent_runtime.tool_call_completed",
            {"arguments": {"url": "http://h/item?id=1"}},
        ),
    )
    coverage = build_input_coverage(events)
    assert coverage["discovered_count"] == 2
    assert coverage["tested_count"] == 1
    assert coverage["untested_count"] == 1
    assert coverage["untested"][0]["param"] == "name"
    # There is no `untested_reason` reading.  The field used to be the constant string
    # "not_attempted", published as if it were measured: the console rendered it under
    # "未测原因" (the reason these inputs are untested) and it said the same thing on every
    # run, whatever the run did.  The reason is not recorded anywhere, and the honest
    # reading for a gap with no record is the console's own "not recorded" -- so the field
    # is gone rather than filled in.
    assert "untested_reason" not in coverage


def test_probe_output_counts_as_a_request() -> None:
    """The deterministic web-surface probe really issues its URLs, so its
    assessment is request evidence -- the same convention ``endpoint_coverage``
    already uses."""

    coverage = build_input_coverage(
        (_Event("web_surface.assessed", {"urls": ["http://h/item?id=1&name=x"]}),)
    )
    assert coverage["discovered_count"] == 2
    assert coverage["tested_count"] == 2
    assert coverage["untested_count"] == 0


def test_endpoint_without_query_contributes_nothing() -> None:
    events = (_Event("agent_runtime.tool_call_completed", {"arguments": {"url": "http://h/"}}),)
    coverage = build_input_coverage(events)
    assert coverage["discovered_count"] == 0
    assert coverage["untested_count"] == 0


def test_extra_urls_expand_the_inventory() -> None:
    coverage = build_input_coverage((), extra_urls=["http://h/search?q=abc&lang=en"])
    assert coverage["discovered_count"] == 2
    assert {row["param"] for row in coverage["untested"]} == {"q", "lang"}


def test_tool_summary_starting_with_a_url_is_not_parsed_as_a_url() -> None:
    summary = (
        "http://127.0.0.1:9100 [302 Found] Apache[2.4.25] "
        "RedirectLocation[login.php] http://127.0.0.1:9100/login.php [200 OK]"
    )
    events = (_Event("agent_runtime.tool_call_completed", {"summary": summary}),)

    coverage = build_input_coverage(events, extra_urls=["http://h/search?q=1"])

    assert coverage["discovered_count"] == 1
    assert coverage["untested_count"] == 1


def test_malformed_url_values_are_ignored_not_fatal() -> None:
    coverage = build_input_coverage((), extra_urls=["http://127.0.0.1:9100::::"])

    assert coverage["discovered_count"] == 0
    assert coverage["untested_count"] == 0


def test_form_inputs_join_the_same_inventory() -> None:
    """A form field derived by the surface model is part of the same count as a
    query parameter (design review 03 §4.2/4.3)."""

    coverage = build_input_coverage(
        (_Event("agent_runtime.tool_call_completed", {"arguments": {"url": "http://h/search?q=1"}}),),
        extra_inputs=[
            {
                "endpoint": "http://h/comment",
                "method": "POST",
                "location": "body_form",
                "name": "body",
                "source_ref": "ev_form",
            }
        ],
    )
    assert coverage["discovered_count"] == 2
    assert coverage["tested_count"] == 1
    untested = {row["param"]: row for row in coverage["untested"]}
    assert untested["body"]["location"] == "body_form"
    assert untested["body"]["method"] == "POST"


def test_structural_form_controls_do_not_become_untested_vulnerability_inputs() -> None:
    coverage = build_input_coverage(
        (),
        extra_inputs=[
            {
                "endpoint": "http://h/login.php",
                "method": "POST",
                "location": "body_form",
                "name": "user_token",
                "declared_type": "hidden",
            },
            {
                "endpoint": "http://h/login.php",
                "method": "POST",
                "location": "body_form",
                "name": "submit",
                "declared_type": "submit",
            },
            {
                "endpoint": "http://h/login.php",
                "method": "POST",
                "location": "body_form",
                "name": "username",
                "declared_type": "text",
            },
        ],
    )

    assert coverage["discovered_count"] == 1
    assert coverage["untested_count"] == 1
    assert coverage["untested"][0]["param"] == "username"
    assert coverage["context_only_input_count"] == 2
    assert {row["param"] for row in coverage["context_only"]} == {"user_token", "submit"}


def test_query_controls_are_reported_as_context_instead_of_proof_debt() -> None:
    coverage = build_input_coverage(
        (),
        extra_urls=["http://h/admin/?c=D%3BO%3DA&security=low&id=1"],
    )

    assert coverage["discovered_count"] == 1
    assert coverage["untested"][0]["param"] == "id"
    assert coverage["context_only_input_count"] == 2
    assert {row["param"] for row in coverage["context_only"]} == {"c", "security"}


def test_recorded_input_points_are_read_from_events() -> None:
    """What Stage 1 recorded as ``input_points`` must flow into the read model
    without a second wiring step (design review 03 §4.2)."""

    events = (
        _Event(
            "web_surface.assessed",
            {
                "urls": ["http://h/search?q=abc"],
                "input_points": [
                    {
                        "endpoint": "http://h/comment",
                        "method": "POST",
                        "location": "body_form",
                        "name": "body",
                        "source_ref": "ev_form",
                    },
                    {
                        "endpoint": "http://h/upload",
                        "method": "POST",
                        "location": "upload",
                        "name": "file",
                        "source_ref": "ev_form",
                    },
                ],
            },
        ),
    )
    coverage = build_input_coverage(events)
    assert coverage["discovered_count"] == 3
    locations = {row["location"] for row in coverage["untested"]}
    assert {"body_form", "upload"} <= locations


def test_host_tool_batch_request_arguments_mark_inputs_tested() -> None:
    events = (
        _Event(
            "host.tool_batch.completed",
            {
                "host_run_id": "host-1",
                "recent_results": [
                    {
                        "call_id": "call-1",
                        "tool_id": "curl_http_probe",
                        "status": "success",
                        "request_arguments": {
                            "url": "http://h/item?id=1"
                        },
                        "evidence_refs": ["ev-1"],
                    }
                ],
            },
        ),
    )

    coverage = build_input_coverage(events)

    assert coverage["discovered_count"] == 1
    assert coverage["tested_count"] == 1
    assert coverage["untested_count"] == 0
