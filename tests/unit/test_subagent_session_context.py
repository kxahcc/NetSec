from __future__ import annotations

from pathlib import Path
import sys
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.app_helpers import _subagent_session_context  # noqa: E402


def test_session_context_is_factual_and_does_not_leak_cookies() -> None:
    context = _subagent_session_context(
        SimpleNamespace(
            credential_accepted_refs=("ev-login",),
            authenticated_surface_refs=("ev-authenticated-index",),
        )
    )

    assert context["credential_accepted_refs"] == ("ev-login",)
    assert context["authenticated_surface_refs"] == ("ev-authenticated-index",)
    assert "curl_http_probe" in context["policy"]
    assert "Do not reconstruct login/cookies" in context["policy"]
    assert "cookie" not in context["policy"].lower().replace("cookies", "")


def test_session_context_is_absent_without_an_authenticated_surface() -> None:
    state = SimpleNamespace(
        credential_accepted_refs=(),
        authenticated_surface_refs=(),
    )
    assert _subagent_session_context(state) == {}
