"""r19: ref lists written as objects must land as ids, never as dict reprs.

The model writes ``l3_candidate_refs`` both ways -- bare ids and
``[{"id": "l3c_x", "type": "sql_injection"}]``.  ``_structured_refs_from_response``
stringified the object form, so the event stream carried channel ids like
``"{'id': 'l3c_x', 'type': 'sql_injection'}"``.  Nothing could match those to a
declared class: r19 registered 25 of 32 channels that way, ``hash_claim_id``
hashed 98 ids against 57 declared ones, and nine report rows fell back to
proof-ref naming.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_legacy_v2_runtime.runner_helpers import (  # noqa: E402
    _ref_strings,
    _structured_refs_from_response,
)


def test_ref_strings_resolve_objects_and_drop_the_unnamable() -> None:
    assert _ref_strings(["a", {"id": "b"}, {"ref": "c"}]) == ("a", "b", "c")
    assert _ref_strings([{"unrelated": 1}]) == ()
    assert _ref_strings({"id": "d"}) == ("d",)
    assert _ref_strings("  e  ") == ("e",)


def test_structured_refs_never_contain_a_dict_repr() -> None:
    parsed = {
        "status": "completed",
        "l3_candidate_refs": [
            {"id": "l3c_sqli", "type": "sql_injection", "url": "http://h/a?id=1"},
            "l3c_xss",
        ],
        "poc_strategy_refs": [{"id": "poc_sqli", "type": "sql_injection"}],
        "command_primitive_refs": [{"ref": "cmd_1", "channel": "command_injection"}],
        "l4_control_refs": [{"ref": "l4_1"}],
        "l5_impact_refs": [{"ref": "l5_1"}],
        "checkpoint_refs": [{"id": "ckpt_1"}],
    }
    refs = _structured_refs_from_response(
        parsed,
        envelope={"agent_role": "host_pentest", "node_id": "l3_safe_validation"},
        task={"task_id": "t1", "worker_kind": "host_pentest"},
    )

    assert tuple(refs["l3_candidate_refs"]) == ("l3c_sqli", "l3c_xss")
    assert tuple(refs["poc_strategy_refs"]) == ("poc_sqli",)
    assert tuple(refs["command_primitive_refs"]) == ("cmd_1",)
    assert tuple(refs["l4_control_refs"]) == ("l4_1",)
    assert tuple(refs["l5_impact_refs"]) == ("l5_1",)
    assert tuple(refs["checkpoint_refs"]) == ("ckpt_1",)
    flat = [item for values in refs.values() if isinstance(values, list) for item in values]
    assert all("{" not in str(item) and ":" not in str(item)[:1] for item in flat), flat


def test_the_declared_facts_inside_a_ref_object_survive() -> None:
    """The id is not the only thing a ref object carries.

    r19 wrote its declared classes *only* inside the refs (no ``l3_candidates``
    list at all), so taking the id and dropping the rest would still leave the
    channel unclassified.  The producer keeps the declaring keys, and the claim
    registry reads them as declared facts.
    """

    from netsec_control_plane.claim_registry import declared_claim_facts

    parsed = {
        "status": "completed",
        "l3_candidate_refs": [
            {
                "id": "l3c_sqli",
                "type": "sql_injection",
                "url": "http://h/a?id=1",
                "evidence": "toolenv_1",
            }
        ],
    }
    refs = _structured_refs_from_response(
        parsed,
        envelope={"agent_role": "host_pentest", "node_id": "l3_safe_validation"},
        task={"task_id": "t1", "worker_kind": "host_pentest"},
    )
    declared = refs["declared_claim_objects"]
    assert len(declared) == 1 and declared[0]["id"] == "l3c_sqli"

    facts = declared_claim_facts({"declared_claim_objects": declared})
    assert facts["l3c_sqli"]["category"] == "sql_injection"
    assert facts["l3c_sqli"]["target"] == "http://h/a?id=1"


def test_command_primitive_coverage_alias_requires_model_confirmation_and_evidence() -> None:
    parsed = {
        "status": "completed",
        "l3_channel_coverage": {
            "channels": [
                {
                    "obligation_id": "obligation:web:input:sqli",
                    "class": "sql_injection",
                    "url": "http://h/vulnerabilities/sqli/?id=1",
                    "method": "GET",
                    "param": "id",
                    "verdict": "confirmed",
                    "method_detail": "differential_error_probe",
                    "evidence_refs": ["ev_target_bound_1"],
                },
                {
                    "obligation_id": "obligation:web:input:upload",
                    "class": "file_upload",
                    "url": "http://h/vulnerabilities/upload/",
                    "method": "POST",
                    "param": "uploaded",
                    "verdict": "unresolved",
                    "evidence_refs": ["ev_target_bound_2"],
                },
            ]
        }
    }
    refs = _structured_refs_from_response(
        parsed,
        envelope={
            "agent_role": "host_pentest",
            "node_id": "command_primitive_verification",
            "engagement_id": "eng",
            "run_id": "run",
        },
        task={"task_id": "task", "worker_kind": "host_pentest"},
    )

    assert len(refs["command_primitive_refs"]) == 1
    declared = refs["declared_claim_objects"][-1]
    assert declared["class"] == "sql_injection"
    assert declared["url"] == "http://h/vulnerabilities/sqli/?id=1"
    assert declared["method"] == "GET"
    assert declared["parameter"] == "id"
    assert declared["evidence_ref"] == "ev_target_bound_1"
    assert declared["proof_type"] == "readback"
    assert parsed["evidence_ref_ids"] == ["ev_target_bound_1"]
