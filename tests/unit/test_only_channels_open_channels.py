"""Only ids that name a target or a class open a channel.

Measured on r30 (eng_8de26749375f4715b088): the channel registry opened 35
channels, 12 of which had an empty target and no class -- bare type words
(``candidate``, ``hypothesis``), proof references (``command_primitive:...``,
``l4_control:...``, ``l5_impact:...``), and obligation ids
(``obligation:web:endpoint:...``).  These are not channels; they are ids that
ended up in a channel ref list.  Opening them as channels is what made the
console's channel panels unreadable and the channel graph empty.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "packages" / "contracts"))
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))

from netsec_control_plane.claim_registry import (  # noqa: E402
    channel_registrations,
    registered_claim_ids,
)


def test_a_bare_type_word_does_not_open_a_channel() -> None:
    body = {
        "work_order_refs": ["candidate", "hypothesis"],
        "candidate_finding_refs": [],
    }
    assert registered_claim_ids(body) == {}


def test_a_proof_reference_does_not_open_a_channel() -> None:
    body = {
        "work_order_refs": [
            "command_primitive:exec-cmdi-uid-readback",
            "l4_control:cmdi-exec-ping-readback",
            "l5_impact:cmdi-exec-uid-readback",
        ],
    }
    assert registered_claim_ids(body) == {}


def test_an_obligation_id_does_not_open_a_channel() -> None:
    body = {
        "work_order_refs": [
            "obligation:web:endpoint:http://dvwa/login.php::::auth_bypass",
        ],
    }
    assert registered_claim_ids(body) == {}


def test_a_declared_finding_with_target_and_class_opens_a_channel() -> None:
    body = {
        "candidate_finding_refs": ["finding_login_interface"],
        "declared_claim_objects": [
            {
                "id": "finding_login_interface",
                "category": "login-interface",
                "target": "http://dvwa/login.php",
            },
        ],
    }
    ids = registered_claim_ids(body)
    assert "finding_login_interface" in ids
    assert ids["finding_login_interface"] == "declared_object"


def test_a_declared_object_with_no_target_and_no_class_does_not_open() -> None:
    body = {
        "work_order_refs": ["some_config_key"],
        "declared_claim_objects": [
            {"id": "some_config_key"},  # no target, no category
        ],
    }
    assert registered_claim_ids(body) == {}


def test_channel_registrations_only_return_channels() -> None:
    body = {
        "work_order_refs": ["candidate", "command_primitive:proof"],
        "candidate_finding_refs": ["finding_real"],
        "declared_claim_objects": [
            {
                "id": "finding_real",
                "category": "sqli",
                "target": "http://dvwa/vulnerabilities/sqli/",
            },
        ],
    }
    rows = channel_registrations(body)
    ids = [row["claim_id"] for row in rows]
    assert "finding_real" in ids
    assert "candidate" not in ids
    assert "command_primitive:proof" not in ids
