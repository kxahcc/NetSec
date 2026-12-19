"""The intake planner's reason for a target reaches the asset's source reference.

The reason is the operator's answer to "why did the system pick this target", and it used to be
dropped when the plan was committed: the payload kept only `target.value`, and the asset's source
reference had no field for it.  It rides along now -- the discovery carries `source_note` and the
source reference keeps it -- so the console has something to say.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
for relative in ("packages/contracts", "services/control_plane", "services/web_intel"):
    sys.path.insert(0, str(REPO_ROOT / relative))

from netsec_control_plane.operator_intake import (  # noqa: E402
    OperatorIntakeTarget,
    _initial_discoveries,
)
from netsec_web_intel_agent.normalization import candidate_asset_from_discovery  # noqa: E402


def _target(**overrides) -> OperatorIntakeTarget:
    values = {
        "target_type": "url",
        "value": "http://dvwa.example.test:9100/login.php",
        "host": "dvwa.example.test",
        "port": 9100,
        "scheme": "http",
        "path": "/login.php",
        "confidence": 0.95,
        "reason": "URL was explicitly supplied by the operator.",
    }
    values.update(overrides)
    return OperatorIntakeTarget(**values)


def test_the_reason_rides_from_the_target_to_the_asset_source() -> None:
    discoveries = _initial_discoveries((_target(),))
    assert discoveries, "the planner produced no discovery"
    for discovery in discoveries:
        assert discovery.source_note == "URL was explicitly supplied by the operator."
        asset = candidate_asset_from_discovery(discovery)
        assert asset.sources, "the asset lost its source reference"
        assert asset.sources[0].note == "URL was explicitly supplied by the operator."


def test_a_candidate_asset_tells_the_operator_why_it_exists() -> None:
    asset = candidate_asset_from_discovery(_initial_discoveries((_target(),))[0])
    assert asset.status.value == "candidate"
    assert asset.sources[0].note, "a candidate with no note is a token the operator cannot read"


def test_merging_sources_keeps_a_reason_it_already_had() -> None:
    """A later pass with no words must not blank the note the operator is reading."""

    from netsec_v2_contracts import SourceReference
    from netsec_web_intel_agent.normalization import _merge_sources

    with_note = SourceReference(source_id="operator_intake", source_type="scope_seed", note="why")
    without = SourceReference(source_id="operator_intake", source_type="scope_seed", note="")
    merged = _merge_sources((with_note,), (without,))
    assert [source.note for source in merged] == ["why"]
