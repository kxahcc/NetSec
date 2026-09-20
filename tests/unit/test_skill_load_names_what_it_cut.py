"""A Skill body the model only partly receives has to say so.

Measured 2026-09-20 on ``wstg-inpv-05``: SKILL.md is 16,657 characters as the registry serves
it, ``skill_load`` returned the first 6,000, and the payload said "SKILL.md is loaded now" --
no flag, no counts, no pointer to the rest.  A model following that procedure had no way to
know a third of it was missing.  (The pointer works: the control plane resolves
``netsec://skills/<name>`` to the real file.)

The rule this pins: the returned text may be bounded, but the payload must name the bound and
the way to the remainder -- and a body that fits must not tell the model to go fetch the rest.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "services" / "skill-service"))

from agent.core.skills import _loaded_body_payload, load_skill_by_name  # noqa: E402

#: A Skill from the shipped library whose body is longer than the load budget.
LONG_SKILL = "wstg-inpv-05"


def test_a_cut_body_reports_the_counts_and_the_way_back() -> None:
    body = "step\n" * 4000  # 20,000 characters
    payload = _loaded_body_payload(body, resource_uri="netsec://skills/example", max_chars=6000)

    assert payload["truncated"] is True
    assert payload["body_chars"] == len(body)
    assert payload["guidance_chars"] == 6000
    assert payload["guidance"] == body[:6000]
    assert "resource_read(netsec://skills/example)" in payload["resource_loading"]
    assert str(len(body)) in payload["resource_loading"]


def test_a_body_that_fits_does_not_send_the_model_looking() -> None:
    body = "short procedure"
    payload = _loaded_body_payload(body, resource_uri="netsec://skills/example", max_chars=6000)

    assert payload["truncated"] is False
    assert payload["guidance"] == body
    assert payload["body_chars"] == payload["guidance_chars"] == len(body)
    assert "Read the rest" not in payload["resource_loading"]
    assert "loaded in full" in payload["resource_loading"]


def test_the_real_library_skill_reports_its_own_cut() -> None:
    """The rule has to hold for a real Skill, not only for a synthetic body."""

    payload = load_skill_by_name(name=LONG_SKILL, include_registry_skills=True)
    assert payload["body_chars"] > payload["guidance_chars"] > 0, payload["body_chars"]
    assert payload["truncated"] is True
    assert payload["resource_uri"] == f"netsec://skills/{LONG_SKILL}"
    assert payload["resource_uri"] in payload["resource_loading"]


def test_the_check_notices_a_silent_cut() -> None:
    """Non-vacuity: the shape the defect had -- text only, no counts -- fails the rule."""

    body = "step\n" * 4000
    silent = {"guidance": body[:6000]}
    assert "truncated" not in silent and "body_chars" not in silent
    with_flag = _loaded_body_payload(body, resource_uri="netsec://skills/example", max_chars=6000)
    assert "truncated" in with_flag and "body_chars" in with_flag
