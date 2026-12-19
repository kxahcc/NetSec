"""A transient upstream fetch failure must not be retried per keyword (T9).

The r10 acceptance run recorded two `external_mcp:cve:cve_by_product` failures,
both answering `isError=true` with "Error: fetch failed" after ~11s.  A live
re-check of the same call returned 44 CVEs in 1.3s, so the failure was a
transient provider outage inside the MCP server, not a connector defect.

What the control plane should do with that shape: recognise it, stop trying the
other keyword spellings (they hit the same unreachable provider), and fall
through to the local curated/learned table instead of paying the timeout again.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.route_cve_intel import (  # noqa: E402
    _mcp_payload_is_transport_failure,
)


def test_the_recorded_r10_failure_shape_is_classified() -> None:
    recorded = {
        "status": "called",
        "decision": "allow",
        "response_preview": json.dumps(
            {"content": [{"text": "Error: fetch failed", "type": "text"}], "isError": True}
        ),
    }
    assert _mcp_payload_is_transport_failure(recorded) is True


def test_a_structured_result_envelope_is_classified() -> None:
    assert _mcp_payload_is_transport_failure(
        {"result": {"content": [{"type": "text", "text": "Error: ECONNREFUSED"}], "isError": True}}
    )
    assert _mcp_payload_is_transport_failure(
        {"result": {"content": [{"type": "text", "text": "socket hang up"}], "isError": True}}
    )


def test_a_real_result_is_not_a_transport_failure() -> None:
    payload_ok = {
        "result": {
            "content": [
                {"type": "text", "text": json.dumps({"total": 44, "cves": [{"id": "CVE-1999-0236"}]})}
            ],
            "isError": False,
        }
    }
    assert _mcp_payload_is_transport_failure(payload_ok) is False
    assert _mcp_payload_is_transport_failure({"response_preview": "not json"}) is False
    assert _mcp_payload_is_transport_failure({}) is False
