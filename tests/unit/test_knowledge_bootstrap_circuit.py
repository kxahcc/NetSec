from __future__ import annotations

import sys
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))


def test_knowledge_bootstrap_circuit_breaker_is_per_backend() -> None:
    from netsec_control_plane.app_helpers import _knowledge_bootstrap_degraded_until

    class Backend:
        pass

    first = Backend()
    second = Backend()
    _knowledge_bootstrap_degraded_until[first] = time.monotonic() + 60.0

    assert first in _knowledge_bootstrap_degraded_until
    assert second not in _knowledge_bootstrap_degraded_until
