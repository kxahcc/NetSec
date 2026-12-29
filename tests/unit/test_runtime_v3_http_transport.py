from __future__ import annotations

import socket

import pytest

from agent.providers import http_transport


ADDRESS = ("api.example.test", 443)
IPV4_INFO = (
    socket.AF_INET,
    socket.SOCK_STREAM,
    socket.IPPROTO_TCP,
    "",
    ("203.0.113.10", 443),
)
IPV6_INFO = (
    socket.AF_INET6,
    socket.SOCK_STREAM,
    socket.IPPROTO_TCP,
    "",
    ("2001:db8::10", 443, 0, 0),
)


class _Socket:
    def __init__(self, family: int, *, fail: bool = False) -> None:
        self.family = family
        self.fail = fail
        self.timeouts: list[float | None] = []
        self.connected: tuple | None = None
        self.closed = False
        self.bound: tuple[str, int] | None = None

    def settimeout(self, timeout: float | None) -> None:
        self.timeouts.append(timeout)

    def bind(self, address: tuple[str, int]) -> None:
        self.bound = address

    def connect(self, address: tuple) -> None:
        if self.fail:
            raise OSError("address unavailable")
        self.connected = address

    def close(self) -> None:
        self.closed = True


def test_connect_prefers_ipv4_even_when_ipv6_resolves_first(monkeypatch) -> None:
    created: list[_Socket] = []

    def fake_getaddrinfo(*args, **kwargs):
        del args, kwargs
        return [IPV6_INFO, IPV4_INFO]

    def fake_socket(family, socktype, proto):
        del socktype, proto
        sock = _Socket(family)
        created.append(sock)
        return sock

    monkeypatch.setattr(http_transport.socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(http_transport.socket, "socket", fake_socket)

    result = http_transport.connect_prefer_ipv4(ADDRESS, 30, None)

    assert result.family == socket.AF_INET
    assert len(created) == 1
    assert created[0].connected == ("203.0.113.10", 443)
    assert created[0].timeouts[0] <= http_transport.MAX_ADDRESS_CONNECT_SECONDS


def test_connect_falls_back_to_ipv6_after_bounded_ipv4_failure(monkeypatch) -> None:
    created: list[_Socket] = []

    def fake_getaddrinfo(*args, **kwargs):
        del args, kwargs
        return [IPV6_INFO, IPV4_INFO]

    def fake_socket(family, socktype, proto):
        del socktype, proto
        sock = _Socket(family, fail=family == socket.AF_INET)
        created.append(sock)
        return sock

    monkeypatch.setattr(http_transport.socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(http_transport.socket, "socket", fake_socket)

    result = http_transport.connect_prefer_ipv4(ADDRESS, 10, None)

    assert result.family == socket.AF_INET6
    assert [sock.family for sock in created] == [socket.AF_INET, socket.AF_INET6]
    assert created[0].closed is True
    assert created[1].connected == ("2001:db8::10", 443, 0, 0)


def test_connect_raises_last_address_error(monkeypatch) -> None:
    def fake_getaddrinfo(*args, **kwargs):
        del args, kwargs
        return [IPV4_INFO]

    def fake_socket(family, socktype, proto):
        del family, socktype, proto
        return _Socket(socket.AF_INET, fail=True)

    monkeypatch.setattr(http_transport.socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(http_transport.socket, "socket", fake_socket)

    with pytest.raises(OSError, match="address unavailable"):
        http_transport.connect_prefer_ipv4(ADDRESS, 10, None)
