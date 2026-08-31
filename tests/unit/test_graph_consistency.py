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
