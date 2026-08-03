from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "web-intel-agent"))
sys.path.insert(0, str(ROOT / "services" / "skill-service"))
sys.path.insert(0, str(ROOT / "services" / "knowledge-service"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.dns_interactions import (  # noqa: E402
    build_dns_response,
    handle_dns_packet,
    parse_dns_query,
)
from netsec_control_plane.interactions import InteractionStore  # noqa: E402


def _dns_query(token: str, domain: str = "cb.example.com", query_id: int = 0x1234) -> bytes:
    header = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    labels = f"{token}.{domain}".split(".")
    qname = b"".join(bytes([len(label)]) + label.encode("ascii") for label in labels) + b"\x00"
    return header + qname + struct.pack("!HH", 1, 1)


def test_parse_dns_query_extracts_token_prefix() -> None:
    packet = _dns_query("deadbeef")
    query_id, qname = parse_dns_query(packet)
    assert query_id == 0x1234
    assert qname == "deadbeef.cb.example.com"


def test_handle_dns_packet_records_callback_and_returns_response() -> None:
    store = InteractionStore()
    token, _url, _expires = store.start(purpose="dns oob", ttl_seconds=600)
    packet = _dns_query(token)

    response = handle_dns_packet(store, packet, "203.0.113.7")

    assert len(response) >= 12
    assert struct.unpack("!H", response[0:2])[0] == 0x1234
    assert struct.unpack("!H", response[2:4])[0] & 0x8000  # response bit
    assert struct.unpack("!H", response[4:6])[0] == 1  # question echoed
    entry, records = store.poll(token)
    assert entry is not None
    assert len(records) == 1
    assert records[0].method == "DNS"
    assert records[0].path == f"{token}.cb.example.com"
    assert records[0].source_ip == "203.0.113.7"


def test_build_dns_response_matches_query_id() -> None:
    packet = _dns_query("abc123", query_id=0xABCD)
    response = build_dns_response(packet)
    assert struct.unpack("!H", response[0:2])[0] == 0xABCD
