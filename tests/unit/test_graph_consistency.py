import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "agent-framework"))

from netsec_agent_framework.graph_consistency import validate_graph_spec
from netsec_agent_framework.graph_spec import build_netsec_v2_graph_spec
from netsec_agent_framework.host_stage_graph import build_host_pentest_graph_spec


def test_global_graph_spec_is_internally_coherent():
    spec = build_netsec_v2_graph_spec()
    assert validate_graph_spec(spec) == ()


def test_host_graph_spec_is_internally_coherent():
    spec = build_host_pentest_graph_spec()
    assert validate_graph_spec(spec) == ()

def test_global_spec_matches_compiled_graph():
    from netsec_agent_framework.graph_consistency import compare_spec_to_compiled
    from netsec_agent_framework.langgraph_backend import compile_netsec_v2_langgraph, build_netsec_dry_run_node_handlers
    try:
        compiled = compile_netsec_v2_langgraph(node_handlers=build_netsec_dry_run_node_handlers())
    except Exception as exc:
        if "LangGraph is not installed" in str(exc):
            return
        raise
    spec = build_netsec_v2_graph_spec()
    assert compare_spec_to_compiled(spec, compiled) == ()


def test_host_spec_matches_compiled_graph():
    from netsec_agent_framework.graph_consistency import compare_spec_to_compiled
    from netsec_agent_framework.host_stage_graph import compile_host_pentest_langgraph
    try:
        compiled = compile_host_pentest_langgraph()
    except Exception as exc:
        if "LangGraph is not installed" in str(exc):
            return
        raise
    spec = build_host_pentest_graph_spec()
    assert compare_spec_to_compiled(spec, compiled) == ()
