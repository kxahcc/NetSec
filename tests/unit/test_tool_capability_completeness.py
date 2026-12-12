"""Guards for the capability-completeness principle.

Every registered, available, in-scope tool must stay callable in every phase.
The target-loop prompt steers capability discovery without deleting specialists
from the stable catalogue.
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

from netsec_legacy_v2_runtime.runner_helpers import _initial_messages_system  # noqa: E402
from netsec_legacy_v2_runtime.runner_helpers import (  # noqa: E402
    _PARALLEL_TOOL_MAX_WORKERS,
    _parallel_tool_batch_eligible,
)

# Tool names that must never appear as an example in the prompt: naming one tool
# turns the specialist set into decoration.
FORBIDDEN_EXEMPLARS = ("curl", "sqlmap", "ffuf", "nuclei", "zap", "hydra", "whatweb")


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


def _task(target_agent: bool = False) -> dict:
    metadata = {"target_agent_task": True, "host_target_loop": True} if target_agent else {}
    return {"agent_role": "host_pentest", "metadata": metadata}


@pytest.mark.parametrize("target_agent", [False, True])
def test_operating_contract_names_no_specific_tool(target_agent: bool) -> None:
    """The persistent Run Agent prompt carries its own copy of the guidance, so
    both prompt shapes must stay free of tool-name exemplars."""

    text = _initial_messages_system({}, _task(target_agent))
    lowered = text.lower()
    for name in FORBIDDEN_EXEMPLARS:
        assert name not in lowered, name


@pytest.mark.parametrize("target_agent", [False, True])
def test_operating_contract_advertises_tool_discovery(target_agent: bool) -> None:
    """The function list is a phase recommendation, so the model must be told how
    to reach the rest of the registry."""

    text = _initial_messages_system({}, _task(target_agent))
    for name in ("tool_search", "tool_detail", "tool_call"):
        assert name in text, name
