"""Channels from the execution envelope carry their category; obligation ids don't open channels."""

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


def test_execution_envelope_attack_channels_are_declared_objects() -> None:
    """The envelope carries Stage 1's attack channels three levels deep in metadata.

    Measured on eng_phase1d_clean_20261025: 22 channels, all "unclassified" with
    empty targets, while the envelope itself carried category="technology" — the
    registry just couldn't see the nesting.
    """

    body = {
        "metadata": {
            "agent_execution_envelope": {
                "context_refs": {
                    "attack_channels": [
                        {
                            "channel_id": "candidate:asm-technology-001",
                            "category": "technology",
                            "target": "http://dvwa/",
                        },
                        {
                            "channel_id": "candidate:asm-auth-002",
                            "category": "authentication",
                            "target": "http://dvwa/login.php",
                        },
                    ]
                }
            }
        },
        "work_order_refs": ["candidate:asm-technology-001"],
    }
    ids = registered_claim_ids(body)
    assert "candidate:asm-technology-001" in ids
    rows = channel_registrations(body)
    by_id = {row["claim_id"]: row for row in rows}
    assert by_id["candidate:asm-technology-001"]["category"] == "technology"
    assert by_id["candidate:asm-technology-001"]["target"] == "http://dvwa/"


def test_an_obligation_ref_does_not_open_a_channel() -> None:
    """The model wrote obligation ids into work_order_refs; they are not channels."""

    body = {
        "work_order_refs": [
            "obligation:web:endpoint:http://dvwa/login.php::::auth_bypass",
        ],
    }
    assert registered_claim_ids(body) == {}


def test_envelope_channels_with_no_category_or_target_still_do_not_open() -> None:
    body = {
        "metadata": {
            "agent_execution_envelope": {
                "context_refs": {
                    "attack_channels": [
                        {"channel_id": "bare"},  # no category, no target
                    ]
                }
            }
        },
    }
    assert registered_claim_ids(body) == {}
