"""The Agent can reach its own library: skills, knowledge and its own history.

Two silent losses of the same shape, both measured on the live catalogue:

* the skills family carries ``category: skill_memory`` while the safety policies allow
  ``skill_lookup``; the group mapping fell through to the raw category, so all four skill
  tools were dropped from every bucket -- 139 skills in the library, none of them reachable
  by name, while the worker prompt still said "you must call skill_load";
* ``run_history_search`` fell through to ``execution_history`` for the same reason.

A tool the model cannot see is not a capability, so these are asserted at the catalogue the
model is actually handed, for every role.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from fastapi.testclient import TestClient  # noqa: E402
from netsec_control_plane import create_app  # noqa: E402
from netsec_control_plane.store import InMemoryControlPlaneStore  # noqa: E402

_SKILL_TOOLS = ("skill_search", "skill_load")
_READ_TOOLS = ("knowledge_search", "run_history_search")


def _visible(role: str) -> set[str]:
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    client.post(
        "/engagements",
        json={"engagement_id": f"eng-library-{role}", "root_domains": ["example.test"]},
    )
    catalog = client.post(
        f"/engagements/eng-library-{role}/agent-tools:inspect",
        json={"agent_role": role, "include_unregistered": True},
    ).json()
    return {
        str(item.get("tool_id"))
        for bucket in ("bootstrap_tools", "callable_tools", "gated_tools")
        for item in (catalog.get(bucket) or ())
    }


def test_the_skills_family_is_visible_to_every_role() -> None:
    for role in ("host_pentest", "web_asset_intelligence", "supervisor"):
        listed = _visible(role)
        missing = [tool for tool in _SKILL_TOOLS if tool not in listed]
        assert missing == [], f"{role} cannot see {missing}"


def test_the_reading_tools_are_visible_to_every_role() -> None:
    for role in ("host_pentest", "web_asset_intelligence", "supervisor"):
        listed = _visible(role)
        missing = [tool for tool in _READ_TOOLS if tool not in listed]
        assert missing == [], f"{role} cannot see {missing}"
