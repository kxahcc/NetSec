"""Guards for the coverage fan-out's bounds and its dedupe key.

The fan-out was reported as waste after a run spawned 27 per-channel validators
that all failed -- but they all failed on the same 422 telemetry bug (fixed in
768c61e7), and the fan-out is bounded by construction: at most ``max_groups`` new
groups per dispatch, already-dispatched groups excluded, and a
``min_channels`` gate. These guards pin the two boundaries that a refactor could
silently drop: the dedupe key contract and the policy coercion.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.subagent_parallel import (  # noqa: E402
    SubagentFanoutPolicy,
    dispatched_fanout_categories,
)


def test_dispatched_categories_are_read_from_the_spawn_marker() -> None:
    """The dedupe reads ``payload.metadata.spawn_reason`` +
    ``subagent_parallel_group``; if either side of that contract drifts, the
    fan-out silently re-dispatches the same category at every validation node."""

    events = [
        {
            "payload": {
                "metadata": {
                    "spawn_reason": "coverage_fanout",
                    "subagent_parallel_group": "sqli",
                }
            }
        },
        {
            "payload": {
                "metadata": {
                    "spawn_reason": "coverage_fanout",
                    "subagent_parallel_group": "xss",
                }
            }
        },
        # An operator-initiated spawn is not a fan-out and must not consume a slot.
        {"payload": {"metadata": {"spawn_reason": "operator", "subagent_parallel_group": "csrf"}}},
        {"payload": {}},
    ]

    assert dispatched_fanout_categories(events) == frozenset({"sqli", "xss"})


def test_an_explicit_zero_can_disable_the_fan_out() -> None:
    """``should_fan_out`` checks ``min_channels < 1`` as its off switch, but
    ``int(raw or 2)`` coerced an explicit 0 back to the default, so the switch was
    unreachable and the fan-out could not be configured off."""

    assert SubagentFanoutPolicy.from_mapping({"min_channels": 0}).min_channels == 0
    assert SubagentFanoutPolicy.from_mapping({}).min_channels == 2
    assert SubagentFanoutPolicy.from_mapping({"min_channels": ""}).min_channels == 2


def test_max_groups_is_never_zero() -> None:
    """A zero group cap would make the fan-out spin without producing anything."""

    assert SubagentFanoutPolicy.from_mapping({"max_groups": 0}).max_groups >= 1
    assert SubagentFanoutPolicy.from_mapping({"max_groups": "bad"}).max_groups == 4
