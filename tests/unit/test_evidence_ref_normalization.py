"""Evidence references must survive the model round-trip as ids.

The model receives evidence *objects* and may hand them back in that shape (and
the workspace state used to `str()` whatever it was given).  The stored
"id" then became `"{'schema_version': ..., 'evidence_id': 'ev_tool_...'}"`,
which can never match a real evidence id: the terminal-state projection reported
`confirmed_without_evidence_ref` for channels whose attempts plainly carried
`ev_tool_*` evidence, and the report counted zero accepted evidence.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.channel_journal import normalize_evidence_ref_ids  # noqa: E402
from netsec_control_plane.evidence_replay import _judgement_evidence_ids  # noqa: E402
from netsec_legacy_v2_runtime.runner_helpers import _normalize_evidence_judgement_schema  # noqa: E402


def test_evidence_objects_and_ids_normalize_to_ids() -> None:
    assert normalize_evidence_ref_ids(
        [
            {"schema_version": "v2.contracts/1", "evidence_id": "ev_tool_1"},
            "ev_tool_2",
            "{'evidence_id': 'ev_tool_3'}",  # already-stringified garbage
            {},
            None,
        ]
    ) == ("ev_tool_1", "ev_tool_2")


def test_judgement_singular_evidence_alias_survives_normalization() -> None:
    normalized = _normalize_evidence_judgement_schema(
        (
            {
                "status": "confirmed",
                "evidence_ref_id": "ev_tool_42",
            },
        )
    )

    assert normalized[0]["evidence_id"] == "ev_tool_42"
    assert normalized[0]["evidence_ref"] == "ev_tool_42"
    assert normalized[0]["evidence_refs"] == ("ev_tool_42",)
    assert _judgement_evidence_ids(normalized[0]) == ("ev_tool_42",)
