from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from agent.core.models import Scope  # noqa: E402
from netsec_legacy_v2_runtime.runner_helpers import _scope_from_envelope  # noqa: E402


def test_execution_envelope_carries_the_exact_target_endpoint() -> None:
    fallback = Scope(allowed_hosts=("fallback.test",))

    scope = _scope_from_envelope(
        {"target": "http://127.0.0.1:9100/"},
        fallback=fallback,
    )

    assert scope.allowed_hosts == ("127.0.0.1",)
    assert scope.allowed_endpoints == ("127.0.0.1:9100",)


def test_execution_envelope_structured_target_uses_its_url() -> None:
    fallback = Scope(allowed_hosts=("fallback.test",))

    scope = _scope_from_envelope(
        {
            "target": {
                "url": "http://127.0.0.1:9100/vulnerabilities/xss_s/",
                "ip": "127.0.0.1",
                "port": 9100,
            }
        },
        fallback=fallback,
    )

    assert scope.allowed_hosts == ("127.0.0.1",)
    assert scope.allowed_endpoints == ("127.0.0.1:9100",)
