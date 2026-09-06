from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
for sub in ("packages/contracts", "services/agent-framework", "services/web-intel-agent", "services/skill-service", "services/knowledge-service", "services/api"):
    sys.path.insert(0, str(ROOT / sub))

from netsec_control_plane.app_helpers import (  # noqa: E402
    _DEFAULT_MODULE_INDEX_WORDLIST,
    _host_stage_attack_channels,
)


def _host_run(lab_profile_ref: str = "") -> SimpleNamespace:
    return SimpleNamespace(
        engagement_id="eng-modules",
        run_id="run-modules",
        handoff=SimpleNamespace(
            hypotheses=(),
            scope_snapshot=SimpleNamespace(lab_profile_ref=lab_profile_ref),
        ),
    )


def _store(observed_paths: tuple[str, ...]) -> SimpleNamespace:
    return SimpleNamespace(
        get_web_assessment=lambda eid: SimpleNamespace(
            web_surface=SimpleNamespace(observed_paths=observed_paths),
        ),
    )


def _channels(host_run, store) -> list[dict]:
    return list(_host_stage_attack_channels(host_run, (), store=store))


def test_generic_wordlist_has_no_per_target_aliases():
    # weak_id / weak_session_ids are DVWA path aliases; they must be discovered
    # from observed paths/hrefs, never seeded from the generic wordlist.
    assert "weak_id" not in _DEFAULT_MODULE_INDEX_WORDLIST
    assert "weak_session_ids" not in _DEFAULT_MODULE_INDEX_WORDLIST


def test_module_index_seeds_without_lab_profile():
    # A real target with no lab profile still gets deterministic module-index
    # seeding from the generic OWASP wordlist once /vulnerabilities/ is observed.
    # sqli was already observed, so it is covered via observed_surface; the
    # remaining OWASP modules must still be seeded by module_index_enum.
    channels = _channels(
        _host_run(lab_profile_ref=""),
        _store(("http://x/vulnerabilities/sqli/",)),
    )
    sources = {ch.get("source") for ch in channels}
    assert "observed_surface" in sources
    assert "module_index_enum" in sources
    seeded = {ch["finding_id"] for ch in channels if ch.get("source") == "module_index_enum"}
    assert "candidate:module-index-xss_r" in seeded
    assert "candidate:module-index-xss_s" in seeded
    assert "candidate:module-index-xss_d" in seeded
    assert "candidate:module-index-commandi" in seeded
    assert "candidate:module-index-brute" in seeded
    assert "candidate:module-index-upload" in seeded


def test_lab_profile_entries_merge_on_top_of_generic_wordlist():
    channels = _channels(
        _host_run(lab_profile_ref="configs/lab-module-profiles.yaml"),
        _store(("http://x/vulnerabilities/",)),
    )
    seeded = {ch["finding_id"] for ch in channels if ch.get("source") == "module_index_enum"}
    assert "candidate:module-index-sqli" in seeded
    assert "candidate:module-index-upload" in seeded
    assert "candidate:module-index-sqli_blind" in seeded
