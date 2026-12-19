from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "packages" / "contracts"), str(ROOT / "services" / "control_plane")]

from netsec_control_plane.reporting import _category_label  # noqa: E402


def test_report_uses_canonical_class_labels_for_known_spelling_variants() -> None:
    assert _category_label("cross_site_scripting", zh=False) == "xss"
    assert _category_label("cross_site_scripting", zh=True) != "未分类"
