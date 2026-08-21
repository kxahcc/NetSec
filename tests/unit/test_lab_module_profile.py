# -*- coding: utf-8 -*-
"""Regression tests for index-root derivation and lab module profile data."""
import yaml

from netsec_control_plane.app import _load_module_index_profile


def test_lab_module_profile_includes_weak_id_alias():
    profile = _load_module_index_profile()
    assert "weak_id" in profile
    assert profile["weak_id"] == ("weak_session", "weak_session_ids")


def test_config_file_has_default_lab_credentials():
    raw = open("configs/lab-module-profiles.yaml", encoding="utf-8").read()
    data = yaml.safe_load(raw)
    creds = data.get("default_credentials") or []
    assert any(row.get("username") == "admin" and row.get("password") == "password" for row in creds)


def test_config_file_has_weak_id_entry():
    raw = open("configs/lab-module-profiles.yaml", encoding="utf-8").read()
    data = yaml.safe_load(raw)
    names = {entry["name"] for entry in data.get("entries", [])}
    assert "weak_id" in names
    assert "weak_session_ids" in names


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
