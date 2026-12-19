"""The system-status card publishes next-step codes, not sentences (C.100 family).

`_system_status_recommended_actions()` wrote finished English sentences and the console
translated them by matching the sentence, so the reader's language depended on a regex --
and the one sentence with no rule (the all-checks-passed line) reached a Chinese screen
verbatim.  `flow_state.recommended_actions` had already moved to codes, guarded by
`test_flow_state_codes.py`; this is the same rule for the system-status card.

The console's half is `apps/web/src/features/settings/settings-action-codes.ts` (code ->
copy key) plus `apps/web/scripts/check-settings-actions.mjs`, which reads this module's
`SYSTEM_STATUS_ACTION_CODES` and both locales.
"""

from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane import InMemoryControlPlaneStore, create_app  # noqa: E402
from netsec_control_plane.app_helpers import (  # noqa: E402
    SYSTEM_STATUS_ACTION_CODES,
    _system_status_recommended_actions,
)


def test_every_recommendation_is_a_declared_code() -> None:
    actions = _system_status_recommended_actions(
        model_configured=False,
        database_configured=False,
        embedding_configured=False,
        missing_tool_count=3,
    )

    assert actions, "an unconfigured host has something to recommend"
    for action in actions:
        assert action in SYSTEM_STATUS_ACTION_CODES, f"undeclared action code: {action!r}"
        assert " " not in action, f"the producer is writing a sentence again: {action!r}"


def test_the_all_checks_passed_line_is_a_code_too() -> None:
    """The sentence that leaked: the console had no rule for it, so it reached the reader
    in English.  Its code is what the console translates."""

    actions = _system_status_recommended_actions(
        model_configured=True,
        database_configured=True,
        embedding_configured=True,
        missing_tool_count=0,
    )

    assert actions == ["create_task_then_validate"]


def test_the_endpoint_publishes_the_same_codes() -> None:
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))

    status = client.get("/system/status").json()
    actions = status["recommended_actions"]

    assert actions, (
        "a fresh in-memory host has no model configured, so it must recommend something -- "
        "an empty list here would make this check vacuous"
    )
    for action in actions:
        assert action in SYSTEM_STATUS_ACTION_CODES, f"undeclared action code: {action!r}"
