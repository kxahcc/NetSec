"""Minimal UDP DNS callback listener for pure-DNS out-of-band proof.

Some blind XXE / SSRF / command-injection paths only emit DNS queries (no
HTTP callback).  This module parses standard DNS queries, records the QNAME
under its first label (the interaction token) and answers with a REFUSED/empty
response so the target still observes a valid DNS exchange.  It intentionally
does not implement a full authoritative server.
"""

from __future__ import annotations

import socket
import struct
import threading
from typing import Any

from .interactions import InteractionRecord, InteractionStore


def parse_dns_query(packet: bytes) -> tuple[int, str] | None:
    """Return (query_id, qname) for a single-question DNS query, else None."""

    if len(packet) < 12:
        return None
    query_id = struct.unpack("!H", packet[0:2])[0]
    qdcount = struct.unpack("!H", packet[4:6])[0]
    if qdcount == 0:
        return query_id, ""
    offset = 12
    labels: list[str] = []
    while offset < len(packet):
        length = packet[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            # Compression pointer: query name continues elsewhere; for
            # recording purposes the prefix we already decoded is sufficient.
            offset += 2
            break
        offset += 1
        if offset + length > len(packet):
            return None
        labels.append(packet[offset : offset + length].decode("ascii", errors="replace"))
        offset += length
    return query_id, ".".join(labels)


def build_dns_response(packet: bytes) -> bytes:
    """Echo the question with an empty NOERROR answer (records the query)."""

    if len(packet) < 12:
        return b""
    query_id = struct.unpack("!H", packet[0:2])[0]
    qdcount = struct.unpack("!H", packet[4:6])[0]
    flags = 0x8180  # response, recursion available, NOERROR
    header = struct.pack("!HHHHHH", query_id, flags, qdcount, 0, 0, 0)
    question = packet[12:]
    return header + question


def handle_dns_packet(
    store: InteractionStore,
    data: bytes,
    source_ip: str,
) -> bytes:
    """Record one DNS callback and return the wire response."""

    parsed = parse_dns_query(data)
    response = build_dns_response(data)
    if parsed is not None:
        query_id, qname = parsed
        if qname:
            token = qname.split(".", 1)[0].lower()
            if token and all(character in "0123456789abcdef" for character in token):
                store.record(
                    token,
                    InteractionRecord(
                        token=token,
                        method="DNS",
                        path=qname[:500],
                        query=f"id={query_id}",
                        source_ip=source_ip,
                    ),
                )
    return response


class DnsInteractionServer:
    def __init__(self, store: InteractionStore, *, host: str, port: int) -> None:
        self.store = store
        self.host = host
        self.port = port
        self._socket: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._start_error: str = ""

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((self.host, self.port))
            if self.port == 0:
                self.port = int(sock.getsockname()[1])
        except OSError as exc:
            self._start_error = f"{type(exc).__name__}: {exc}"
            self._socket = None
            return
        self._socket = sock
        self._thread = threading.Thread(
            target=self._serve,
            name="netsec-dns-interaction-listener",
            daemon=True,
        )
        self._thread.start()

    def _serve(self) -> None:
        sock = self._socket
        if sock is None:
            return
        while True:
            try:
                data, address = sock.recvfrom(4096)
                response = handle_dns_packet(self.store, data, str(address[0] or ""))
                if response:
                    sock.sendto(response, address)
            except OSError:
                return

    def stop(self) -> None:
        if self._socket is not None:
            try:
                self._socket.close()
            finally:
                self._socket = None

    def snapshot(self) -> dict[str, Any]:
        return {
            "enabled": bool(self._thread is not None and self._thread.is_alive()),
            "host": self.host,
            "port": self.port,
            "error": self._start_error,
        }
