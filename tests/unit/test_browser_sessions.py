from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from netsec_control_plane.browser_sessions import (  # noqa: E402
    BrowserSession,
    BrowserSessionCreateRequest,
    BrowserSessionStore,
    authenticated_session_is_fresh,
    detect_challenge,
)
from netsec_control_plane.app_helpers import (  # noqa: E402
    _merge_browser_session_headers,
)
from netsec_control_plane.spa_snapshot import (  # noqa: E402
    SpaSnapshotCreateRequest,
    SpaSnapshotStore,
)
from agent.core.tool_registry import ToolRegistry  # noqa: E402


class _FakeSessionStore:
    def __init__(self, sessions: list[BrowserSession]) -> None:
        self.sessions = sessions

    def list(self, engagement_id: str, *, solved_only: bool = False) -> tuple[BrowserSession, ...]:
        return tuple(
            session
            for session in self.sessions
            if session.engagement_id == engagement_id and (not solved_only or session.challenge_solved)
        )


def _session(
    *,
    target: str,
    cookies: dict[str, str],
    headers: dict[str, str] | None = None,
    solved: bool = True,
    authenticated: bool = False,
) -> BrowserSession:
    return BrowserSession(
        session_id=f"session-{target}",
        engagement_id="eng-test",
        target=target,
        correlation_group=target,
        cookies=cookies,
        headers=headers or {},
        user_agent="test",
        challenge_kind="cloudflare",
        challenge_solved=solved,
        authenticated=authenticated,
        last_verified_at=datetime.now(timezone.utc) if authenticated else None,
        source="browser_verify",
    )


def test_merge_browser_session_headers_reuses_solved_cookies_for_same_host() -> None:
    store = _FakeSessionStore(
        [
            _session(
                target="http://challenge.test/",
                cookies={"cf_clearance": "abc123", "session": "xyz"},
                headers={"User-Agent": "test-browser"},
            )
        ]
    )
    merged = _merge_browser_session_headers(store, "eng-test", "http://challenge.test/login", {})
    assert merged["Cookie"] == "cf_clearance=abc123; session=xyz"
    assert merged["User-Agent"] == "test-browser"


def test_merge_browser_session_headers_reuses_fresh_authenticated_login_session() -> None:
    store = _FakeSessionStore(
        [
            _session(
                target="http://target.test/login.php",
                cookies={"PHPSESSID": "authenticated", "security": "low"},
                headers={"User-Agent": "login-client"},
                solved=False,
                authenticated=True,
            )
        ]
    )

    merged = _merge_browser_session_headers(
        store,
        "eng-test",
        "http://target.test/vulnerabilities/exec/",
        {"Content-Type": "application/x-www-form-urlencoded"},
    )

    assert merged["Cookie"] == "PHPSESSID=authenticated; security=low"
    assert merged["User-Agent"] == "login-client"


def test_merge_browser_session_headers_does_not_override_explicit_cookie() -> None:
    store = _FakeSessionStore(
        [_session(target="http://challenge.test/", cookies={"cf_clearance": "abc123"})]
    )
    merged = _merge_browser_session_headers(
        store,
        "eng-test",
        "http://challenge.test/login",
        {"Cookie": "session=explicit"},
    )
    assert merged["Cookie"] == "session=explicit"


def test_merge_browser_session_headers_ignores_other_hosts_and_unsolved() -> None:
    store = _FakeSessionStore(
        [
            _session(target="http://other.test/", cookies={"a": "1"}),
            _session(target="http://challenge.test/", cookies={"b": "2"}, solved=False),
        ]
    )
    assert _merge_browser_session_headers(store, "eng-test", "http://challenge.test/x", {}) == {}


def test_detect_challenge_classifies_providers() -> None:
    assert detect_challenge(
        response_status=403,
        response_headers={"Ruix": "Mozilla", "Server": "nginx"},
        response_body_preview="",
    )["challenge_kind"] == "ruiyin"
    assert detect_challenge(
        response_status=403,
        response_headers={"cf-chl": "1", "cf-ray": "abc"},
        response_body_preview="challenge",
    )["challenge_kind"] == "cloudflare"
    assert detect_challenge(
        response_status=403,
        response_headers={"Akamai": "x", "_abck": "1"},
        response_body_preview="",
    )["challenge_kind"] == "akamai"
    assert detect_challenge(
        response_status=403,
        response_headers={"awswaf-token": "x"},
        response_body_preview="",
    )["challenge_kind"] == "aws_waf"
    assert detect_challenge(
        response_status=403,
        response_headers={},
        response_body_preview="Please enable JavaScript and continue",
    )["challenge_kind"] == "generic_js"
    assert detect_challenge(
        response_status=200,
        response_headers={},
        response_body_preview="captcha required",
    )["challenge_kind"] == "captcha"
    assert detect_challenge(
        response_status=200,
        response_headers={"content-type": "text/html"},
        response_body_preview="welcome",
    )["challenge_kind"] == "none"


def test_detect_challenge_recommends_browser_solve() -> None:
    result = detect_challenge(
        response_status=403,
        response_headers={"cf-chl": "1"},
        response_body_preview="challenge",
    )
    assert result["recommended_action"] == "browser_solve"
    captcha = detect_challenge(
        response_status=200,
        response_headers={},
        response_body_preview="captcha",
    )
    assert captcha["recommended_action"] == "captcha_human"


def test_browser_session_store_roundtrip_and_observation(tmp_path: Path) -> None:
    store = BrowserSessionStore(tmp_path / "browser-sessions.json")
    session = store.create(
        "eng-1",
        BrowserSessionCreateRequest(
            target="https://portal.example.test/login",
            source="browser_verify",
        ),
    )
    assert session.correlation_group == "portal.example.test"
    assert session.challenge_solved is False

    updated = store.update_from_observation(
        "eng-1",
        session.session_id,
        cookies={"session": "abc"},
        challenge_kind="none",
        challenge_solved=True,
    )
    assert updated is not None
    assert updated.cookies == {"session": "abc"}
    assert updated.challenge_solved is True
    assert updated.last_verified_at is not None
    assert len(store.list("eng-1", solved_only=True)) == 1
    assert len(store.list("eng-1", solved_only=False)) == 1


def test_browser_session_preserves_authenticated_login_provenance(tmp_path: Path) -> None:
    store = BrowserSessionStore(tmp_path / "browser-sessions.json")
    session = store.create(
        "eng-1",
        BrowserSessionCreateRequest(
            target="https://portal.example.test",
            source="browser_verify",
            authenticated=True,
            cookies={"session": "abc"},
        ),
    )

    loaded = store.get("eng-1", session.session_id)
    assert loaded is not None
    assert loaded.authenticated is True
    assert loaded.last_verified_at is not None


def test_authenticated_session_freshness_has_a_bounded_reuse_window() -> None:
    now = datetime.now(timezone.utc)
    assert authenticated_session_is_fresh(
        {
            "authenticated": True,
            "last_verified_at": (now - timedelta(minutes=5)).isoformat(),
        },
        now=now,
    )
    assert not authenticated_session_is_fresh(
        {
            "authenticated": True,
            "last_verified_at": (now - timedelta(minutes=31)).isoformat(),
        },
        now=now,
    )


def test_browser_session_mark_solved_and_missing(tmp_path: Path) -> None:
    store = BrowserSessionStore(tmp_path / "browser-sessions.json")
    session = store.create(
        "eng-1",
        BrowserSessionCreateRequest(
            target="https://portal.example.test/",
            correlation_group="portal.example.test",
        ),
    )
    updated = store.mark_solved("eng-1", session.session_id, actor_id="agent_worker")
    assert updated is not None and updated.challenge_solved is True
    assert store.mark_solved("eng-1", "missing", actor_id="agent_worker") is None


def test_c3_c4_tools_registered_in_registry() -> None:
    registry = ToolRegistry.from_file(
        Path(__file__).resolve().parents[2] / "configs" / "shared" / "tool-registry.yaml"
    )
    for tool_id in (
        "browser_session_create",
        "browser_session_observe",
        "browser_session_mark_solved",
        "browser_session_list",
        "poc_contract_create",
        "poc_contract_verify",
        "poc_contract_list",
        "spa_snapshot_record",
        "spa_snapshot_list",
    ):
        tool = registry.get(tool_id)
        assert tool is not None, tool_id
        assert tool.input_schema is not None, tool_id
    verify = registry.get("browser_verify")
    assert verify is not None
    schema = verify.input_schema or {}
    assert "load_cookie_jar_path" in schema
    assert "cookie_jar_save_path" in schema


def test_spa_snapshot_store_roundtrip(tmp_path: Path) -> None:
    store = SpaSnapshotStore(tmp_path / "spa-snapshots.json")
    snapshot = store.create(
        "eng-1",
        SpaSnapshotCreateRequest(
            target="https://app.example.test/",
            title="dashboard",
            final_url="https://app.example.test/#/reports",
            routes=("/login", "/reports"),
            api_calls=(
                {"method": "GET", "url": "/api/reports"},
                {"method": "POST", "url": "/api/reports/export"},
            ),
            dom_features=("canvas", "data-table"),
            js_evaluations=({"kind": "evaluate", "script": "window.__APP__", "result": "ok"},),
        ),
    )
    assert store.get("eng-1", snapshot.snapshot_id) is not None
    listed = store.list("eng-1")
    assert len(listed) == 1
    assert len(listed[0].api_calls) == 2
    assert store.list("eng-2") == ()
