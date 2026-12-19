"""F23: every worker sees the skeleton; only the judge sees the thresholds.

A worker was told "bind target-bound evidence" and left to guess what shape that
meant, while the platform's actual threshold table (class -> required depth) lived in
configuration the model never saw.  Publishing the table would invite the model to
argue with the gate; withholding the skeleton makes it produce claims instead of
proofs.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.evidence_standard import (  # noqa: E402
    EVIDENCE_SHAPE_QUESTIONS,
    EVIDENCE_SHAPE_VOCABULARY,
    render_evidence_skeleton,
)


def test_the_skeleton_has_one_home() -> None:
    from netsec_control_plane.coverage_guidance import (
        EVIDENCE_SHAPE_QUESTIONS as from_guidance_questions,
        EVIDENCE_SHAPE_VOCABULARY as from_guidance_vocabulary,
    )

    assert from_guidance_questions == EVIDENCE_SHAPE_QUESTIONS
    assert from_guidance_vocabulary == EVIDENCE_SHAPE_VOCABULARY


def test_the_skeleton_asks_the_four_questions_and_names_the_shapes() -> None:
    skeleton = render_evidence_skeleton()
    assert len(skeleton["questions"]) == 4
    assert "readback" in skeleton["vocabulary"] and "differential" in skeleton["vocabulary"]
    # Generic by construction: no path, no payload, no target detail.
    text = json.dumps(skeleton, ensure_ascii=False)
    for leaked in ("http://", "/vulnerabilities", "{{", "--", "etc/passwd"):
        assert leaked not in text, leaked


def test_every_node_contract_carries_the_skeleton() -> None:
    from netsec_legacy_v2_runtime.runner_helpers import _node_output_contract

    for node_id, worker_kind in (
        ("l4_control_validation", "host_pentest"),
        ("web_attack_channel_review", "host_pentest"),
        ("host_evidence_judge", "host_pentest"),
        ("web_surface_assessment", "web_surface"),
    ):
        contract = _node_output_contract(
            envelope={"agent_role": worker_kind, "node_id": node_id},
            task={"task_id": "t", "worker_kind": worker_kind, "metadata": {"target_phase": node_id}},
        )
        assert "evidence_skeleton" in contract, node_id
        assert len(contract["evidence_skeleton"]["questions"]) == 4


def test_the_skeleton_reaches_the_assembled_prompt() -> None:
    from netsec_legacy_v2_runtime.runner_helpers import _initial_messages_parts

    envelope = {
        "objective": "Prove the work order.",
        "system_prompt": "You are the host pentest worker.",
        "node_id": "l4_control_validation",
        "target": {"value": "http://h/a"},
        "task_prompt": "l4 prompt",
    }
    task = {
        "task_id": "task-l4",
        "agent_role": "host_pentest",
        "worker_kind": "host_pentest",
        "phase": "l4_control_validation",
        "metadata": {"target_phase": "l4_control_validation"},
    }
    messages, dynamic = _initial_messages_parts(envelope=envelope, task=task)
    rendered = json.dumps([*messages, *dynamic], ensure_ascii=False)
    assert "evidence_skeleton" in rendered
    assert "载荷是否真的进入了这次请求" in rendered
    assert "readback" in rendered


def test_the_threshold_table_stays_on_the_judging_side() -> None:
    """The class -> required-depth table must not travel into a worker prompt."""

    from netsec_legacy_v2_runtime.runner_helpers import _initial_messages_parts

    envelope = {
        "objective": "Prove the work order.",
        "system_prompt": "You are the host pentest worker.",
        "node_id": "l4_control_validation",
        "target": {"value": "http://h/a"},
        "task_prompt": "l4 prompt",
    }
    task = {
        "task_id": "task-l4",
        "agent_role": "host_pentest",
        "worker_kind": "host_pentest",
        "phase": "l4_control_validation",
        "metadata": {"target_phase": "l4_control_validation"},
    }
    messages, dynamic = _initial_messages_parts(envelope=envelope, task=task)
    rendered = json.dumps([*messages, *dynamic], ensure_ascii=False)
    assert "coverage_depths" not in rendered
    assert "required_depth_for" not in rendered
