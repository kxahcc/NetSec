"""A vulnerability class is proved in the Host lane, not by a recon-context request.

``_with_obligation_roles`` used to run the model's bounded experiment first for every web
obligation and return as soon as it ran, so ``_ensure_host_lane_run`` was unreachable whenever
the experiment succeeded.  Measured on the live run (2026-09-21): ``host_run_count=0`` while
class obligations were being "decided" by single requests from the recon context -- no Host
run, no stage-2 session, and a recon close gate (every obligation terminal) that waited on
the whole validation.

Pins:

1. the split the branch relies on is real: a class is not a surface fact, and vice versa;
2. the branch decides that split *before* the experiment, so a class cannot take the cheap
   path out of the lane.
"""

from __future__ import annotations

from pathlib import Path

from netsec_control_plane.obligations import is_surface_fact_class


def test_a_class_is_not_a_surface_fact() -> None:
    for claim_class in ("sqli", "ssrf", "xss", "command_injection", "access_control"):
        assert is_surface_fact_class(claim_class) is False, (
            f"{claim_class} is a vulnerability class: it belongs to the lane that owns its "
            "evidence, not to a single recon-context request"
        )
    for claim_class in ("input_exists", "endpoint_exists", "input_referenced"):
        assert is_surface_fact_class(claim_class) is True, (
            f"{claim_class} is a surface fact: the cheap experiment is the right instrument"
        )


def test_the_branch_splits_before_it_experiments() -> None:
    root = (
        Path(__file__).resolve().parents[2]
        / "services"
        / "control_plane"
        / "netsec_control_plane"
    )
    source = (root / "agent_framework_bridge.py").read_text(encoding="utf-8") + (
        root / "agent_framework_obligation_runtime.py"
    ).read_text(encoding="utf-8")
    split = source.index("class_obligation = not is_surface_fact_class(")
    experiment = source.index("experiment = _prove_obligation_by_experiment(", split)
    lane = source.index("run_ids, lane_failure = _ensure_host_lane_run(", split)
    assert split < experiment < lane, (
        "the class/surface split must be decided before the experiment, and the lane must "
        "still be reachable after it"
    )
