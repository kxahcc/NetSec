"""Every phase the backend can report has a name and a journey step on screen.

Measured 2026-09-21: the phase chain read its anchor from a ``stage1.summary``
event that only the deleted two-stage methodology graph produced, so the phase
after it could never be reached (27 engagements, 0 of them read
``stage2_handoff``).  On the screen the same vocabulary had two further holes: the
card's label table had no entry for ``stage1_summary``, so it printed the raw
token, and the journey stepper inferred its step from substrings, so
``stage2_handoff`` (which spells "handoff", not "host") reported step 1 while the
platform was handing the target to the Host lane.

Fixing one phase is not the point -- the point is that adding a phase can no
longer leave the screen behind.  This reads the set the backend returns and the
set the screen knows, and fails when they differ.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "packages" / "contracts"))
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))

LABELS_TS = REPO_ROOT / "apps" / "web" / "src" / "components" / "agent-conversation-labels.ts"

_RETURNED = re.compile(r'return\s+"([a-z][a-z0-9_]*)"')


def _phases_the_backend_returns(source: str) -> set[str]:
    return set(_RETURNED.findall(source))


def _object_keys(source: str, declaration: str) -> set[str]:
    """Keys of the object literal a ``const NAME ... = {`` / ``function NAME`` declares."""

    start = source.find(declaration)
    if start < 0:
        return set()
    body_start = source.find("{", start)
    if body_start < 0:
        return set()
    depth = 0
    for index in range(body_start, len(source)):
        character = source[index]
        if character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
            if depth == 0:
                return set(re.findall(r"^\s*([a-z][a-z0-9_]*)\s*:", source[body_start:index], re.M))
    return set()


def _backend_phases() -> set[str]:
    import inspect

    from netsec_control_plane import app_helpers

    return _phases_the_backend_returns(inspect.getsource(app_helpers._current_flow_phase))


def test_every_returned_phase_has_a_label() -> None:
    labels = _object_keys(LABELS_TS.read_text(encoding="utf-8"), "export function phaseLabel")
    missing = sorted(_backend_phases() - labels)
    assert missing == [], f"no on-screen label for: {missing}"


def test_every_returned_phase_has_a_journey_step() -> None:
    steps = _object_keys(LABELS_TS.read_text(encoding="utf-8"), "const JOURNEY_STAGE_BY_PHASE")
    missing = sorted(_backend_phases() - steps)
    assert missing == [], f"no journey step for: {missing}"


def test_every_journey_phase_has_a_label() -> None:
    """The step table includes event-derived phases the flow endpoint need not return."""

    source = LABELS_TS.read_text(encoding="utf-8")
    steps = _object_keys(source, "const JOURNEY_STAGE_BY_PHASE")
    labels = _object_keys(source, "export function phaseLabel")
    missing = sorted(steps - labels)
    assert missing == [], f"a journey phase would print its raw token: {missing}"


def test_the_scan_is_not_vacuous() -> None:
    """Both halves are exercised on planted sources, so an empty parse cannot pass."""

    assert _phases_the_backend_returns('if x:\n    return "asset_review"\nreturn "stage2_handoff"\n') == {
        "asset_review",
        "stage2_handoff",
    }
    planted = "const JOURNEY_STAGE_BY_PHASE: Record<string, number> = {\n  asset_review: 1,\n  stage2_handoff: 3,\n};\n"
    assert _object_keys(planted, "const JOURNEY_STAGE_BY_PHASE") == {"asset_review", "stage2_handoff"}
    assert _backend_phases(), "the backend scan found no phases at all"
