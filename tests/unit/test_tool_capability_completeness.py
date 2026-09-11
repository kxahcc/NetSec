"""Guards for the capability-completeness principle.

Every registered, available, in-scope tool must stay callable in every phase.
A node's tool policy exists to steer attention, never to amputate capability.
These tests exist because the opposite shipped: in one acceptance run the Host
executed the validation nodes ~40 times and never once invoked an injection
scanner, because the node policy filtered those tools out of the payload and the
operating contract named raw HTTP calls as the canonical batch.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
for sub in (
    "packages/contracts",
    "services/agent-framework",
    "services/web-intel-agent",
    "services/skill-service",
    "services/knowledge-service",
    "services/api",
):
    sys.path.insert(0, str(ROOT / sub))

from netsec_control_plane.agent_worker_runner import (  # noqa: E402
    _apply_node_tool_preference,
)
from netsec_control_plane.runner_helpers import _initial_messages_system  # noqa: E402
from netsec_control_plane.runner_helpers import (  # noqa: E402
    _PARALLEL_TOOL_MAX_WORKERS,
    _parallel_tool_batch_eligible,
)

SPECIALIST_TOOLS = (
    "sqlmap_safe_probe",
    "nuclei_safe_templates",
    "zap_active_scan",
    "hydra_wordlist_brute",
    "browser_verify",
    "ffuf_content_discovery",
)

# Tool names that must never appear as an example in the prompt: naming one tool
# turns the specialist set into decoration.
FORBIDDEN_EXEMPLARS = ("curl", "sqlmap", "ffuf", "nuclei", "zap", "hydra", "whatweb")


def _tool(name: str) -> dict:
    return {"type": "function", "function": {"name": name, "parameters": {}}}


def _call(name: str) -> dict:
    return {"id": f"call-{name}", "function": {"name": name, "arguments": "{}"}}


def test_read_only_probes_are_batch_parallelizable() -> None:
    """The contract asks for 3-8 independent calls per turn, so a batch of
    read-only probes has to actually run in parallel. Gating parallelism on
    "is a metadata tool" made every probe batch serial, which is why one
    acceptance run issued 39 separate HTTP probes."""

    probes = (
        "curl_http_probe",
        "httpx_probe",
        "whatweb_fingerprint",
        "ffuf_content_discovery",
    )
    assert _parallel_tool_batch_eligible(tuple(_call(name) for name in probes))

    # Mutating or intrusive adapters stay serial, and a lone call is never a batch.
    assert not _parallel_tool_batch_eligible(
        (_call("curl_http_probe"), _call("sqlmap_safe_probe"))
    )
    assert not _parallel_tool_batch_eligible(
        (_call("zap_active_scan"), _call("hydra_wordlist_brute"))
    )
    assert not _parallel_tool_batch_eligible((_call("curl_http_probe"),))


def test_parallel_worker_pool_covers_the_advertised_batch_size() -> None:
    """The prompt advertises batching 3-8 calls; a three-worker pool silently
    made that instruction only partly true."""

    assert _PARALLEL_TOOL_MAX_WORKERS >= 6


def _task(host_run_agent: bool = False) -> dict:
    metadata = {"host_stage_run_agent": True} if host_run_agent else {}
    return {"agent_role": "host_pentest", "metadata": metadata}


def test_node_policy_deprioritizes_but_never_removes_tools() -> None:
    tools = [_tool(name) for name in SPECIALIST_TOOLS] + [
        _tool("curl_http_probe"),
        _tool("knowledge_search"),
    ]
    task = {"metadata": {"host_stage_node": "host_context_bootstrap"}}

    ordered = _apply_node_tool_preference([dict(tool) for tool in tools], task)

    # Nothing is dropped: the payload keeps every tool it arrived with.
    assert len(ordered) == len(tools)
    assert {tool["function"]["name"] for tool in ordered} == {
        tool["function"]["name"] for tool in tools
    }
    # A tool this node does not deprioritise leads, so attention is still steered.
    assert ordered[0]["function"]["name"] == "knowledge_search"
    # The specialists are still present, just later in the payload.
    for name in SPECIALIST_TOOLS:
        assert name in {tool["function"]["name"] for tool in ordered}


@pytest.mark.parametrize("host_run_agent", [False, True])
def test_operating_contract_names_no_specific_tool(host_run_agent: bool) -> None:
    """The persistent Run Agent prompt carries its own copy of the guidance, so
    both prompt shapes must stay free of tool-name exemplars."""

    text = _initial_messages_system({}, _task(host_run_agent))
    lowered = text.lower()
    for name in FORBIDDEN_EXEMPLARS:
        assert name not in lowered, name


@pytest.mark.parametrize("host_run_agent", [False, True])
def test_operating_contract_advertises_tool_discovery(host_run_agent: bool) -> None:
    """The function list is a phase recommendation, so the model must be told how
    to reach the rest of the registry."""

    text = _initial_messages_system({}, _task(host_run_agent))
    for name in ("tool_search", "tool_detail", "tool_call"):
        assert name in text, name
