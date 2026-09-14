"""The deterministic Web probe must reuse an authenticated session when one exists.

Anonymous crawling of a login-wall target reports the login page as the whole
attack surface, and nothing in the run says why.  The binding helper is the
single decision point: session present -> cookies/headers ride along with every
header-capable probe; session absent -> an explicit reason the caller records
as ``auth_session_unavailable``.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.app_helpers import web_probe_session_binding  # noqa: E402
from netsec_v2_contracts import Asset, AssetStatus, AssetType  # noqa: E402


def _asset(asset_type: AssetType, value: str) -> Asset:
    return Asset(
        asset_id=f"asset-{asset_type.value}",
        asset_type=asset_type,
        value=value,
        status=AssetStatus.APPROVED,
        scope_snapshot_id="scope-1",
    )


def _store(sessions: tuple[SimpleNamespace, ...]) -> SimpleNamespace:
    return SimpleNamespace(list=lambda engagement_id: sessions)


def _session(target: str, *, cookies: dict, headers: dict | None = None) -> SimpleNamespace:
    return SimpleNamespace(
        session_id="browser_deadbeef",
        target=target,
        cookies=cookies,
        headers=headers or {},
    )


def test_session_for_the_same_origin_is_bound_to_the_probe() -> None:
    binding = web_probe_session_binding(
        "eng-1",
        (_asset(AssetType.URL, "http://app.test:8080/"),),
        browser_session_store=_store(
            (_session("http://app.test:8080/login.php", cookies={"PHPSESSID": "abc"}),)
        ),
    )
    assert binding["cookies"] == (("PHPSESSID", "abc"),)
    assert binding["session_id"] == "browser_deadbeef"
    assert binding["reason"] == ""


def test_session_for_another_origin_is_not_reused() -> None:
    binding = web_probe_session_binding(
        "eng-1",
        (_asset(AssetType.URL, "http://app.test:8080/"),),
        browser_session_store=_store(
            (_session("http://other.test/", cookies={"PHPSESSID": "abc"}),)
        ),
    )
    assert binding["cookies"] == ()
    assert "no recorded browser session" in binding["reason"]
    assert binding["origin"] == "http://app.test:8080"


def test_session_without_cookies_does_not_count_as_authenticated() -> None:
    binding = web_probe_session_binding(
        "eng-1",
        (_asset(AssetType.URL, "http://app.test:8080/"),),
        browser_session_store=_store((_session("http://app.test:8080/", cookies={}),)),
    )
    assert binding["cookies"] == ()
    assert binding["reason"]


def test_non_url_assets_report_that_no_session_applies() -> None:
    binding = web_probe_session_binding(
        "eng-1",
        (_asset(AssetType.IP, "10.0.0.5"),),
        browser_session_store=_store(()),
    )
    assert binding["cookies"] == ()
    assert binding["reason"] == "no URL asset in this probe batch"
