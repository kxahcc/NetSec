"""The prompt's middle layers: ledger digest and the obligation under work (C18-C20).

The prompt is assembled in four layers -- stable prefix / ledger digest / current
obligation workbench / on-demand pull -- and this module owns the middle two.  Two
properties matter more than the wording:

* the workspace must be **folded, not summarised**: one line per obligation, with its
  named gap, so a reader can reconstruct the ledger from the lines (C20);
* it must stay **out of the stable prefix**: it changes whenever the ledger changes, and
  the segment contract classifies it as volatile (C19).
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for _path in (ROOT / "packages" / "contracts", ROOT / "services" / "control_plane", ROOT):
    sys.path.insert(0, str(_path))

from netsec_control_plane.obligation_workspace import (  # noqa: E402
    build_obligation_workspace,
    render_obligation_workspace,
)
from netsec_legacy_v2_runtime.runner_helpers import (  # noqa: E402
    prompt_payload_segment,
)


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload


def _observation(url: str = "http://target/item") -> _Event:
    return _Event(
        "agent_runtime.tool_loop_turn_recorded",
        {
            "task_id": "task-1",
            "status": "completed",
            "summary": f"fetched {url}",
            "metadata": {"web_access_refs": [f"web_access:{url}"]},
            "tool_result_envelopes": [],
        },
    )


def _hypothesis(target: str, claim_class: str) -> _Event:
    return _Event(
        "agent_runtime.tool_loop_turn_recorded",
        {
            "task_id": "task-1",
            "status": "completed",
            "summary": "proposed a lead",
            "metadata": {
                "agent_hypotheses": [
                    {
                        "target": target,
                        "class": claim_class,
                        "claim": "maybe",
                        "evidence_criteria": ["a readback of the row set"],
                    }
                ]
            },
        },
    )


def test_the_workspace_folds_the_ledger_into_lines() -> None:
    workspace = build_obligation_workspace(
        (_observation(), _hypothesis("http://target/item", "sqli"))
    )
    assert workspace["available"] is True
    # Non-vacuity: a ledger with one open obligation must read as one, not as zero.  The
    # first version of this block read its own key names and would have rendered "0 total"
    # for a non-empty ledger (found while wiring the console projection, which reads the
    # ledger's names: obligation_total / open_obligation_count / obligation_terminal_rate).
    assert workspace["digest"]["total"] == 1
    assert workspace["digest"]["open"] == 1
    assert workspace["digest"]["by_domain"] == {"web": 1}
    rendered = render_obligation_workspace(workspace, language="en-US")
    assert "1 total" in rendered and "1 open" in rendered
    assert "Obligation ledger:" in rendered
    # One line per open obligation, each carrying its own missing list -- folded, not
    # summarised: nothing in the block is prose the reader cannot check.
    for row in workspace["open"]:
        assert row["unit"] in rendered and row["class"] in rendered
        assert "missing:" in rendered


def test_the_current_obligation_is_carried_with_its_gap() -> None:
    events = (_observation(), _hypothesis("http://target/item", "sqli"))
    workspace = build_obligation_workspace(events)
    obligation_id = workspace["open"][0]["obligation_id"]
    focused = build_obligation_workspace(events, current_obligation_id=obligation_id)
    assert focused["current"]["present"] is True
    assert focused["current"]["class"] == "sqli"
    rendered = render_obligation_workspace(focused, language="en-US")
    assert "Current obligation:" in rendered


def test_the_workspace_is_volatile_by_contract() -> None:
    """C19: it changes with the ledger, so it may never sit in the cache prefix."""

    payload = {"task_prompt": "…", "context_refs": {"obligation_workspace": {"available": True}}}
    assert prompt_payload_segment({"task_prompt": "…"}) == "volatile_tail"
    assert prompt_payload_segment(payload) == "volatile_tail"
    # A payload that carries only the claim-invariant keys is still the prefix.
    assert prompt_payload_segment({"instruction_hierarchy": "x"}) == "stable_prefix"


def test_two_workspaces_differ_only_in_the_volatile_layer() -> None:
    """The prefix bytes are a function of the instructions, not of the ledger."""

    first = build_obligation_workspace((_observation(), _hypothesis("http://target/item", "sqli")))
    second = build_obligation_workspace(
        (_observation(), _hypothesis("http://target/item", "sqli"), _hypothesis("http://target/admin", "xss"))
    )
    assert render_obligation_workspace(first) != render_obligation_workspace(second)
    prefix_keys = {"instruction_hierarchy", "execution_policy"}
    assert prompt_payload_segment(prefix_keys) == "stable_prefix"
    for workspace in (first, second):
        volatile = {"task_prompt": render_obligation_workspace(workspace), "context_refs": {}}
        assert prompt_payload_segment(volatile) == "volatile_tail"


def test_an_unavailable_ledger_is_named_not_blank() -> None:
    rendered = render_obligation_workspace({"available": False, "reason": "obligation_ledger_unavailable"})
    assert "unavailable" in rendered and "obligation_ledger_unavailable" in rendered


def test_the_workspace_json_is_bounded() -> None:
    many = tuple(_hypothesis(f"http://target/p{i}", "sqli") for i in range(40))
    workspace = build_obligation_workspace((*many,))
    assert len(workspace["open"]) <= 5
    assert workspace["open_total"] >= len(workspace["open"])
    # The rendered block stays small enough to sit in the per-claim tail.
    assert len(render_obligation_workspace(workspace)) < 1200


def test_the_context_growth_reading_reports_the_shape_of_the_curve() -> None:
    """C20: the reading that says whether folding held the prompt in a band."""

    from netsec_control_plane.context_growth import summarize_context_growth

    def _call(prompt_tokens: int) -> _Event:
        return _Event("agent_runtime.model_call_completed", {"usage": {"prompt_tokens": prompt_tokens}})

    flat = summarize_context_growth((_call(900), _call(950), _call(920)))
    growing = summarize_context_growth((_call(900), _call(1800), _call(3600)))
    assert flat["context_last_over_first"] < 1.5
    assert growing["context_last_over_first"] == 4.0
    assert growing["context_prompt_tokens_median"] == 1800
    report_hook = _Event(
        "agent_runtime.model_call_completed",
        {
            "route": "control_plane_hook",
            "worker_kind": "report_writer",
            "usage": {"prompt_tokens": 50},
        },
    )
    assert summarize_context_growth((report_hook, _call(900), _call(1800), _call(3600)))[
        "context_prompt_tokens_median"
    ] == 1800
    assert summarize_context_growth(())["context_growth_readable"] == "no model calls recorded"
