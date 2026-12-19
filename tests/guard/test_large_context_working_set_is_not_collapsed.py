"""A large provider window must not be turned back into a tiny transcript.

Measured regressions:

* R117: a 96K transcript watermark rewrote the cacheable prefix three times.
* R119: a 126.7K watermark regressed cache reuse to 80.8%.
* R133 follow-up: an attempted 95K watermark was rejected during review.

Prompt size is controlled by the typed workboard and ProofPacket projection.
Changing this guard requires a new cross-run cache benchmark, not a local unit
test adjustment made to match a smaller implementation value.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_legacy_v2_runtime.host_target_loop import (  # noqa: E402
    _HOST_TRANSCRIPT_COMPACT_TO_RATIO,
)
from netsec_legacy_v2_runtime import host_target_worker  # noqa: E402


def test_large_context_profiles_keep_cache_safe_transcript_watermarks() -> None:
    assert host_target_worker._host_transcript_token_limit(900_000) == 316_800
    assert host_target_worker._host_transcript_token_limit(1_000_000) == 320_000
    assert host_target_worker._host_transcript_token_limit(None) == 320_000


def test_compaction_leaves_a_cache_rebuild_tail() -> None:
    assert _HOST_TRANSCRIPT_COMPACT_TO_RATIO <= 0.25
