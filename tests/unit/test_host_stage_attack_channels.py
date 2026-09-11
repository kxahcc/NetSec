from __future__ import annotations

import io
import re
import sys
import tokenize
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
for sub in ("packages/contracts", "services/agent-framework", "services/web-intel-agent", "services/skill-service", "services/knowledge-service", "services/api"):
    sys.path.insert(0, str(ROOT / sub))

from netsec_control_plane import app_helpers  # noqa: E402
from netsec_control_plane.app_helpers import (  # noqa: E402
    _host_stage_attack_channels,
    _observed_path_module,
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


def test_module_vocabulary_is_generic_not_framework_specific():
    """The classification table is universal web vocabulary, so it classifies a
    real target exactly as well as a lab framework."""

    assert _observed_path_module("/shop/sql-injection/") == ("sqli", "sqli")
    assert _observed_path_module("/api/xss/") == ("xss", "xss")
    assert _observed_path_module("/api/upload/") == ("file_upload", "upload")
    assert _observed_path_module("/admin/remote-command/") == ("command_injection", "exec")
    assert _observed_path_module("/totally-unknown-thing/") is None


def test_no_module_names_are_fabricated_without_a_lab_profile():
    """A target with no lab profile must not inherit one framework's module
    names: a hardcoded wordlist put DVWA module names on every target that
    happened to expose an index, which is noise on a real engagement and hides
    the coverage gap instead of exposing it."""

    channels = _channels(
        _host_run(lab_profile_ref=""),
        _store(("http://x/vulnerabilities/sqli/",)),
    )
    sources = {ch.get("source") for ch in channels}
    assert "observed_surface" in sources
    assert "module_index_enum" not in sources


def test_index_links_are_kept_even_when_the_vocabulary_does_not_know_them(
    monkeypatch,
):
    """A module the target itself links from its index is a real candidate even
    when the vocabulary does not recognise the name. Dropping it is what made
    coverage depend on knowing a framework's module names in advance."""

    monkeypatch.setattr(
        app_helpers,
        "_module_index_href_names",
        lambda index_url, events: ["sqli", "totally-unknown-module"],
    )
    channels = _channels(
        _host_run(lab_profile_ref=""),
        _store(("http://x/vulnerabilities/",)),
    )
    href = {
        ch["finding_id"]: ch
        for ch in channels
        if ch.get("source") == "module_index_href"
    }
    assert href["candidate:module-href-sqli"]["category"] == "sqli"
    assert href["candidate:module-href-totally-unknown-module"]["category"] == "unclassified"


def test_lab_profile_still_seeds_module_names_as_data():
    channels = _channels(
        _host_run(lab_profile_ref="configs/lab-module-profiles.yaml"),
        _store(("http://x/vulnerabilities/",)),
    )
    seeded = {ch["finding_id"] for ch in channels if ch.get("source") == "module_index_enum"}
    assert "candidate:module-index-sqli" in seeded
    assert "candidate:module-index-upload" in seeded
    assert "candidate:module-index-sqli_blind" in seeded


def test_control_plane_source_has_no_framework_module_names():
    """Guard the D1 generalisation: lab-framework module names belong in
    per-project data (configs/lab-module-profiles.yaml), never in the code."""

    def _code_and_literals(path: Path) -> str:
        """Source with ``#`` comments stripped.

        String literals are kept on purpose: a framework module name hiding in a
        literal is exactly the defect being guarded against, whereas a comment
        may name a lab path as an example without reintroducing the coupling.
        """

        text = path.read_text(encoding="utf-8-sig")
        keep: list[str] = []
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type == tokenize.COMMENT:
                continue
            keep.append(token.string)
        return "\n".join(keep)

    source = _code_and_literals(ROOT / "services/api/netsec_control_plane/app_helpers.py")
    for name in (
        "commandi",
        "sqli_blind",
        "xss_r",
        "xss_s",
        "xss_d",
        "weak_id",
        "weak_session_ids",
    ):
        # Match the name as a whole string literal: "xss_d" inside "xss_dom"
        # is an internal canonical hint, not a reintroduced framework alias.
        assert not re.search(rf'"{name}"|\'{name}\'', source), name
    assert "_DEFAULT_MODULE_INDEX_WORDLIST" not in source
