"""A proof that can find a skill but cannot read it never gets the method.

Measured on ``eng_8de26749375f4715b088``: the run made six skill searches and **zero**
``skill_load`` calls, so no methodology reached any proof.  The corpus was not the
problem -- the proof loop's action vocabulary was ``request | login | consult |
conclude``, and ``consult`` returns catalogue rows with a 240-character summary.  There
was no way for the model to ask for the body of the skill it had just found, and
``action: "read"`` was an alias for *search*, so the one word that sounds like "give me
the text" did the opposite.

This pins the second half: ``load`` reads one named body, ``read`` with a name means load
and ``read`` with a query still means search, a name the library does not hold is a named
miss rather than an exception, and the run records what it read (name, size, hash)
without a second copy of the corpus.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))
sys.path.insert(0, str(REPO_ROOT / "packages" / "contracts"))

from netsec_control_plane.obligation_consult import (  # noqa: E402
    load_body,
    loaded_reading,
)
from netsec_control_plane.obligation_prove import (  # noqa: E402
    PROVE_ACTIONS,
    run_prove_loop,
    validate_action,
)

OBLIGATION = {
    "obligation_id": "obligation:web:input:http://dvwa.local/login.php:user:auth_bypass",
    "unit_id": "http://dvwa.local/login.php",
    "class": "auth_bypass",
    "endpoint": "http://dvwa.local/login.php",
}


class _Registry:
    def __init__(self, bodies: dict[str, str]) -> None:
        self._bodies = bodies
        self.asked: list[str] = []

    def get_skill(self, name: str):  # noqa: ANN202
        self.asked.append(name)
        if name not in self._bodies:
            raise FileNotFoundError(f"Skill not found: {name}")
        return SimpleNamespace(name=name, title=f"{name} method", body=self._bodies[name])


def test_a_load_action_names_a_skill() -> None:
    validated = validate_action({"action": "load", "name": "wstg-inpv-05"}, obligation=OBLIGATION)
    assert validated["ok"] is True
    assert validated["action"] == "load"
    assert validated["name"] == "wstg-inpv-05"
    assert validated["kind"] == "skill"


def test_read_means_load_when_it_names_a_skill_and_search_when_it_does_not() -> None:
    named = validate_action({"action": "read", "name": "sqli-check"}, obligation=OBLIGATION)
    assert named["ok"] is True and named["action"] == "load"

    searched = validate_action(
        {"action": "read", "kind": "skill", "query": "auth bypass on a login form"},
        obligation=OBLIGATION,
    )
    assert searched["ok"] is True and searched["action"] == "consult"


def test_a_load_without_a_name_is_refused_with_the_reason() -> None:
    refused = validate_action({"action": "load"}, obligation=OBLIGATION)
    assert refused["ok"] is False
    assert refused["reason"] == "load_without_a_name"


def test_the_body_comes_back_or_the_miss_is_named() -> None:
    registry = _Registry({"sqli-check": "1. send ' OR 1=1--\n2. read the error signature"})

    found = load_body(kind="skill", name="sqli-check", skill_registry=registry)
    assert "OR 1=1" in found["body"]
    assert found["body_chars"] > 0
    assert found["miss"] == ""

    missing = load_body(kind="skill", name="no-such-skill", skill_registry=registry)
    assert missing["miss"] == "skill_not_found:no-such-skill"
    assert missing["body"] == ""

    # A corpus without a body says so by name instead of returning nothing.
    document = load_body(kind="knowledge", name="owasp-top10", skill_registry=registry)
    assert document["miss"] == "corpus_has_no_body:knowledge"


def test_the_run_records_what_it_read_without_copying_the_corpus() -> None:
    body = "step one\nstep two"
    reading = load_body(
        kind="skill", name="sqli-check", skill_registry=_Registry({"sqli-check": body})
    )
    recorded = loaded_reading(reading, obligation_id=OBLIGATION["obligation_id"])

    assert recorded["name"] == "sqli-check"
    assert recorded["body_chars"] == len(body)
    assert recorded["body_sha256"]
    assert "body" not in recorded, "the event kept a second copy of the corpus"


def test_the_loop_handed_the_body_to_the_model() -> None:
    answers = [
        {"action": "load", "name": "sqli-check", "why": "the method decides this"},
        {"action": "conclude", "reason": "nothing further to try"},
    ]
    loaded: list[str] = []

    def model_hook(_obligation):  # noqa: ANN001, ANN202
        return answers.pop(0) if answers else None

    def load_runner(action):  # noqa: ANN001, ANN202
        loaded.append(str(action.get("name") or ""))
        return load_body(
            kind="skill", name=str(action.get("name") or ""), skill_registry=_Registry({"sqli-check": "the method"})
        )

    loop = run_prove_loop(
        model_hook=model_hook,
        obligation=OBLIGATION,
        load_runner=load_runner,
        max_actions=4,
    )

    assert loaded == ["sqli-check"]
    load_turns = [row for row in loop["transcript"] if row.get("action") == "load"]
    assert load_turns and load_turns[0]["body"] == "the method"


def test_the_prompt_names_every_action_the_loop_accepts() -> None:
    """An action the prompt does not name is one the model cannot take."""

    from netsec_control_plane.app_helpers import obligation_experiment_prompt  # noqa: PLC0415

    prompt = obligation_experiment_prompt(
        unit=OBLIGATION["unit_id"], claim_class=OBLIGATION["class"]
    )
    for action in PROVE_ACTIONS:
        assert f"`{action}`" in prompt, f"the proof prompt never names {action!r}"
