"""The judge reads bounded observations, and is told what the bound hid.

Measured 2026-09-20: each recorded experiment reached the judge as
``json.dumps(entry)[:4000]`` -- a cut on the *serialised* text.  Two things follow, and both
were live: the model can receive malformed JSON, and a readback longer than the cut simply
stopped with nothing saying so.  The judge decides accepted/refuted/inconclusive from exactly
this block, so a silent cut is the difference between "the effect is not there" and "the effect
is past the cut".

Wanted instead: the recorded structure and its true lengths, valid JSON, and -- when something
had to be left out -- the entries named so the judge can go read them rather than judging from
the part it can see.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.app_helpers import (  # noqa: E402
    _JUDGE_OBSERVATION_FIELD_CHARS,
    obligation_verdict_prompt,
)


def _experiment(index: int, *, evidence_ref: str = "", body_chars: int = 40) -> dict:
    return {
        "evidence_ref": evidence_ref,
        "recorded_at": f"2026-09-20T09:{index:02d}:00Z",
        "plan": {"url": f"http://h/vulnerabilities/sqli/?id={index}", "method": "GET"},
        "observation": {"ok": True, "status": 200, "excerpt": "A" * body_chars},
    }


def _observation_lines(prompt: str) -> list[dict]:
    rows = []
    for line in prompt.splitlines():
        if not line.startswith("{"):
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows


def test_a_long_reading_reaches_the_judge_as_valid_json_with_its_true_length() -> None:
    prompt = obligation_verdict_prompt(
        unit="http://h/vulnerabilities/sqli",
        claim_class="sqli",
        experiments=[_experiment(1, evidence_ref="ev_readback_1", body_chars=3000)],
    )

    rows = _observation_lines(prompt)
    assert rows, "the observation has to reach the judge as a JSON object"
    row = rows[0]
    assert len(row["observation"]["excerpt"]) == _JUDGE_OBSERVATION_FIELD_CHARS
    assert row["truncated_fields"]["observation.excerpt"] == 3000
    assert row["full_reading"] == "ev_readback_1"
    assert "truncated_note" in row


def test_the_old_serialised_cut_would_have_been_malformed_and_mute() -> None:
    """Non-vacuity: the shape the defect had fails both properties the digest keeps."""

    # Long enough that the old 4,000-character cut landed *inside* the JSON.
    long_entry = _experiment(1, evidence_ref="ev_readback_1", body_chars=6000)
    old_style = json.dumps(long_entry, ensure_ascii=False, sort_keys=True, default=str)[:4000]
    with_error = None
    try:
        json.loads(old_style)
    except json.JSONDecodeError as exc:  # the cut landed inside the JSON
        with_error = exc
    assert with_error is not None
    assert "truncated" not in old_style and "full_reading" not in old_style

    # And when the cut did not land inside the JSON (a shorter reading), the old shape was
    # merely mute: the reading was cut and nothing said so.
    mute_entry = _experiment(2, evidence_ref="ev_readback_2", body_chars=3000)
    mute_style = json.dumps(mute_entry, ensure_ascii=False, sort_keys=True, default=str)[:4000]
    assert json.loads(mute_style)["observation"]["excerpt"] == "A" * 3000
    assert "truncated" not in mute_style

    new_style = _observation_lines(
        obligation_verdict_prompt(
            unit="http://h/vulnerabilities/sqli",
            claim_class="sqli",
            experiments=[long_entry],
        )
    )[0]
    assert isinstance(new_style, dict) and new_style["truncated_fields"]


def test_entries_left_out_are_named_and_the_citable_one_is_kept() -> None:
    experiments = [
        _experiment(0, evidence_ref="ev_old_decisive", body_chars=1500),
        *[_experiment(index, body_chars=1500) for index in range(1, 30)],
    ]
    prompt = obligation_verdict_prompt(
        unit="http://h/vulnerabilities/sqli",
        claim_class="sqli",
        experiments=experiments,
    )

    assert "older observation(s) omitted" in prompt
    assert "#" in prompt, "the omitted entries have to be named by index"
    assert "run_history_search" in prompt, "and the way to read them has to be named"
    # The entry that carries evidence a verdict could cite is not the one dropped.
    assert "ev_old_decisive" in prompt


def test_a_small_observation_is_passed_through_without_a_truncation_note() -> None:
    prompt = obligation_verdict_prompt(
        unit="http://h/vulnerabilities/sqli",
        claim_class="sqli",
        experiments=[_experiment(1, evidence_ref="ev_small", body_chars=40)],
    )

    row = _observation_lines(prompt)[0]
    assert row["observation"]["excerpt"] == "A" * 40
    assert "truncated_fields" not in row
    assert "truncated_note" not in row
