"""Stage 1 boundary is drawn over intent/parameters, not tool identity.

The previous rule hid the whole ``nmap_*`` family from the ASM agent, which is
both too strict (httpx/tlsx only describe the Web surface, so an IP/CIDR scope
produced almost no assets) and too weak (a full-range sweep through an allowed
tool still is a Stage 2 intent).  These tests pin the new contract:

* bounded liveness / top-ports / light service intents are allowed in Stage 1;
* full-range sweeps, script intents and the sweep presets are refused;
* the same calls stay allowed once the stage boundary does not apply.
"""

from __future__ import annotations

from agent.core.models import Scope
from agent.core.policy import PolicyEngine
from agent.core.tool_registry import ToolRegistry

REGISTRY = ToolRegistry.from_file("configs/shared/tool-registry.yaml")


def _engine(stage: str | None, mode: str = "open_mode") -> PolicyEngine:
    return PolicyEngine(scope=Scope(allowed_hosts=("example.test",)), mode=mode, stage=stage)


def _evaluate(tool_id: str, arguments: dict[str, object], *, stage: str | None):
    from agent.core.models import ToolCall

    tool = REGISTRY.get(tool_id)
    return _engine(stage).evaluate(tool, ToolCall(tool_id=tool_id, arguments=dict(arguments)))


def test_stage1_allows_bounded_port_intents() -> None:
    allowed_calls = (
        ("nmap_ping_sweep", {"target": "example.test", "reason": "liveness"}),
        ("nmap_host_discovery", {"target": "example.test", "reason": "liveness"}),
        ("nmap_service_scan", {"target": "example.test", "reason": "light service id"}),
        ("naabu_top_ports", {"host": "example.test", "top_ports": 100, "reason": "top ports"}),
        ("nmap_scan", {"target": "example.test", "scan_profile": "top_ports", "reason": "bounded"}),
        ("nmap_scan", {"target": "example.test", "scan_profile": "service_version", "reason": "light"}),
    )
    for tool_id, arguments in allowed_calls:
        decision = _evaluate(tool_id, arguments, stage="asm")
        assert decision.approved, f"{tool_id} {arguments} should be inside the Stage 1 boundary: {decision.reasons}"


def test_stage1_refuses_deep_sweep_and_script_intents() -> None:
    refused_calls = (
        ("nmap_scan", {"target": "example.test", "scan_profile": "full_tcp", "reason": "full sweep"}),
        ("nmap_scan", {"target": "example.test", "scan_profile": "targeted_scripts", "reason": "scripts"}),
        ("nmap_scan", {"target": "example.test", "scan_profile": "top_ports", "scripts": ["vuln"], "reason": "nse"}),
        ("nmap_ping_sweep", {"target": "example.test", "default_scripts": True, "reason": "nse"}),
        ("naabu_top_ports", {"host": "example.test", "top_ports": 65535, "reason": "full sweep"}),
        ("rustscan_fast_ports", {"target": "example.test", "reason": "sweep preset"}),
    )
    for tool_id, arguments in refused_calls:
        decision = _evaluate(tool_id, arguments, stage="asm")
        assert not decision.approved, f"{tool_id} {arguments} must be refused in Stage 1"


def test_stage_boundary_does_not_apply_without_asm_stage() -> None:
    for stage in (None, "host"):
        decision = _evaluate(
            "nmap_scan",
            {"target": "example.test", "scan_profile": "full_tcp", "reason": "stage two"},
            stage=stage,
        )
        assert decision.approved, f"scan_profile=full_tcp must stay allowed for stage={stage!r}"


def test_stage1_nmap_scan_requires_a_declared_profile() -> None:
    decision = _evaluate("nmap_scan", {"target": "example.test", "reason": "no profile"}, stage="asm")
    assert not decision.approved
    assert "profile" in " ".join(decision.reasons)


def test_worker_stage_boundary_reads_the_role_from_the_task() -> None:
    """Regression guard: the tool runtime must not read a non-existent attribute.

    An earlier version used ``self.agent_role`` inside the tool-runtime mixin,
    where only the claimed task exists -- every Stage 1 tool call then died with
    ``AttributeError`` before policy evaluation.
    """

    import inspect

    from netsec_legacy_v2_runtime.agent_worker_runner import _TaskToolRuntime

    source = inspect.getsource(_TaskToolRuntime._stage_boundary)
    code_lines = [
        line for line in source.splitlines() if not line.strip().startswith("#")
    ]
    assert not any("self.agent_role" in line for line in code_lines)

    runtime = _TaskToolRuntime.__new__(_TaskToolRuntime)
    runtime.task = {"agent_role": "web_asset_intelligence"}
    runtime.envelope = {}
    assert runtime._stage_boundary() == "asm"
    runtime.task = {"agent_role": "host_pentest"}
    assert runtime._stage_boundary() == "host"
    runtime.task = {"agent_role": "supervisor"}
    assert runtime._stage_boundary() is None
