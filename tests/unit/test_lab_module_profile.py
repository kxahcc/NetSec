# -*- coding: utf-8 -*-
"""Regression tests for index-root derivation and lab module profile data."""
import yaml
from types import SimpleNamespace

from netsec_control_plane.app_helpers import _load_module_index_profile, bootstrap_host_session


def test_lab_module_profile_has_no_per_target_aliases():
    # weak_id / weak_session_ids are DVWA path aliases; per the design they
    # must not live in the module profile (observed hrefs/paths provide them).
    profile = _load_module_index_profile()
    assert "weak_id" not in profile
    assert "weak_session_ids" not in profile


def test_config_file_has_default_lab_credentials():
    raw = open("configs/lab-module-profiles.yaml", encoding="utf-8").read()
    data = yaml.safe_load(raw)
    creds = data.get("default_credentials") or []
    assert any(row.get("username") == "admin" and row.get("password") == "password" for row in creds)


def test_bootstrap_host_session_builds_url_from_direct_ip_target(monkeypatch):
    from netsec_control_plane import web_login_service

    seen = {}

    class SessionStore:
        pass

    session_store = SessionStore()

    def fake_run_form_login(**kwargs):
        seen.update(kwargs)
        return {
            "outcome": "established",
            "session_id": "session-1",
        }

    monkeypatch.setattr(web_login_service, "run_form_login", fake_run_form_login)

    class Store:
        def __init__(self):
            self.events = []

        def append_event(self, engagement_id, **event):
            self.events.append((engagement_id, event))

    store = Store()
    host_run = SimpleNamespace(
        run_id="host-run-1",
        handoff=SimpleNamespace(
            target=SimpleNamespace(
                url=None,
                host=None,
                ip="127.0.0.1",
                port=9100,
                service=None,
            ),
            scope_snapshot=SimpleNamespace(
                lab_profile_ref="configs/lab-module-profiles.yaml",
            ),
        ),
    )

    jar_path = bootstrap_host_session(
        store=store,
        engagement_id="eng-1",
        host_run=host_run,
        actor_id="operator",
        session_store=session_store,
    )

    assert jar_path == "session-1"
    assert seen["target"] == "http://127.0.0.1:9100"
    assert seen["session_store"] is session_store
    assert seen["credentials"] == [
        {
            "username": "admin",
            "password": "password",
            "why": "credential from the operator-selected lab profile",
        }
    ]
    assert store.events[0][1]["payload"] == {
        "session_id": "session-1",
        "base_url": "http://127.0.0.1:9100",
        "source": "lab_default_credentials",
    }


def test_config_file_has_no_weak_id_entry():
    raw = open("configs/lab-module-profiles.yaml", encoding="utf-8").read()
    data = yaml.safe_load(raw)
    names = {entry["name"] for entry in data.get("entries", [])}
    assert "weak_id" not in names
    assert "weak_session_ids" not in names


def test_observed_child_derives_index_root():
    # Simulate the derivation used by _host_stage_attack_channels: a child path
    # under /vulnerabilities/ must imply the /vulnerabilities/ index root.
    observed = ["http://x/vulnerabilities/xss_d/", "http://x/vulnerabilities/brute/"]
    suffixes = ("/vulnerabilities", "/challenges", "/modules")
    roots = []
    for p in observed:
        low = p.strip().rstrip("/").lower()
        for suffix in suffixes:
            pos = low.find(suffix + "/")
            if pos >= 0:
                roots.append(p.strip().rstrip("/")[: pos + len(suffix)])
    assert "http://x/vulnerabilities" in roots
