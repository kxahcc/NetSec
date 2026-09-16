"""F20: at a declared branch point the model proposes and the platform validates.

The shipped runtime defaults said ``model_routing: true`` while both the dataclass and
the loader fell back to ``false`` -- so a config that simply did not mention the key
silently turned the model off at the only two branch points that ask it.  Measured on
the running deployment: ``runtime/config/*`` carries no ``model_routing`` key, so the
effective value was off.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT))

from agent.core.config import load_app_config  # noqa: E402
from agent.core.models import RunConfig  # noqa: E402
from netsec_agent_framework.state import NetSecAgentGlobalState  # noqa: E402
from netsec_control_plane.agent_framework_bridge import resolve_global_model_route  # noqa: E402


def test_the_dataclass_default_asks_the_model() -> None:
    assert RunConfig(mode="dry_run", output_dir=Path(".")).model_routing is True


def test_a_config_that_omits_the_key_does_not_turn_the_model_off(tmp_path) -> None:
    config = tmp_path / "runtime.yaml"
    config.write_text("run:\n  mode: dry_run\n  output_dir: .\n", encoding="utf-8")
    loaded = load_app_config(config)
    assert loaded.run.model_routing is True


def test_a_config_that_says_false_still_wins(tmp_path) -> None:
    """The switch stays a switch: an operator can still turn the model off."""

    config = tmp_path / "runtime.yaml"
    config.write_text("run:\n  mode: dry_run\n  output_dir: .\n  model_routing: false\n", encoding="utf-8")
    loaded = load_app_config(config)
    assert loaded.run.model_routing is False


def test_by_default_a_legal_proposal_is_applied_and_an_illegal_one_is_not() -> None:
    """The platform still validates: the model proposes, the guard disposes."""

    state = NetSecAgentGlobalState(
        engagement_id="eng-1",
        metadata={"model_routing_enabled": True},
    )
    patch, decision = resolve_global_model_route(
        "scope_confirmation",
        state,
        model_routing_enabled=bool(state.metadata.get("model_routing_enabled")),
        legal_conditions=("web_asset_discovery", "target_selection"),
        proposal_fn=lambda _n, _p, _l: "target_selection",
    )
    assert patch == {"model_next_proposal": "target_selection"}
    assert decision["outcome"] == "present"

    patch, decision = resolve_global_model_route(
        "scope_confirmation",
        state,
        model_routing_enabled=bool(state.metadata.get("model_routing_enabled")),
        legal_conditions=("web_asset_discovery", "target_selection"),
        proposal_fn=lambda _n, _p, _l: "delete_everything",
    )
    assert patch == {}
    assert decision["outcome"] == "illegal"
