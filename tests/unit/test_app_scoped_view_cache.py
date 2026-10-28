from __future__ import annotations

from pathlib import Path
import sys
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.app_models import _AppScopedViewCache  # noqa: E402


def test_first_cache_build_is_single_flight() -> None:
    cache = _AppScopedViewCache(max_age_seconds=60)
    build_started = threading.Event()
    build_count = 0

    def build() -> dict[str, int]:
        nonlocal build_count
        build_count += 1
        build_started.set()
        time.sleep(0.1)
        return {"value": build_count}

    background = threading.Thread(target=lambda: cache.serve("missions", build))
    background.start()
    assert build_started.wait(timeout=1)

    result = cache.serve("missions", build)
    background.join(timeout=1)

    assert result == {"value": 1}
    assert build_count == 1
