# -*- coding: utf-8 -*-
"""Regression tests for the deterministic capability probe executor."""
import pytest
import http.server
import threading

from netsec_control_plane.capability_probe_executor import (
    _numeric_monotonic,
    discover_credentials,
    probe_setup_unauth,
    probe_weak_session,
)


class _StubHandler(http.server.BaseHTTPRequestHandler):
    setup_body = (
        "<html><title>Setup</title><p>Click the 'Create / Reset Database' button</p></html>"
    )
    weak_counter = 0

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path.startswith("/setup.php"):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(_StubHandler.setup_body.encode())
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        if self.path.startswith("/weak_id/"):
            _StubHandler.weak_counter += 1
            self.send_response(200)
            self.send_header("Set-Cookie", f"dvwaSession={_StubHandler.weak_counter}")
            self.end_headers()
            self.wfile.write(b"ok")
            return
        self.send_response(200)
        self.end_headers()


@pytest.fixture()
def stub_server():
    _StubHandler.weak_counter = 0
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _StubHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()


def test_setup_unauth_confirms_from_marker(stub_server):
    out = probe_setup_unauth(stub_server + "/setup.php")
    assert out.ok
    assert "SETUP_UNAUTH_CONFIRMED" in out.markers
    assert "SETUP_UNAUTH_CODE=200" in out.markers


def test_weak_session_confirms_sequential_cookie(stub_server):
    out = probe_weak_session(stub_server + "/weak_id/", base_url=stub_server, credentials=None)
    assert out.ok
    assert "WEAK_SESSION_CONFIRMED" in out.markers
    assert "WEAK_SESSION_SEQUENTIAL=1" in out.markers


def test_numeric_monotonic_accepts_suffix_after_opaque_first_value():
    assert _numeric_monotonic(["abc", "1", "2", "3", "4", "5"])
    assert not _numeric_monotonic(["1", "3", "5", "7", "9"])
    assert not _numeric_monotonic(["1", "2", "3", "4"])


def test_load_netscape_jar_and_discover_paths(tmp_path):
    jar_path = tmp_path / "cookies.txt"
    jar_path.write_text(
        "# Netscape HTTP Cookie File\n"
        "#HttpOnly_192.168.78.1\tFALSE\t/\tFALSE\t0\tPHPSESSID\tabc123\n"
        "192.168.78.1\tFALSE\t/\tFALSE\t0\tsecurity\tlow\n",
        encoding="utf-8",
    )
    from netsec_control_plane.capability_probe_executor import _load_netscape_jar
    jar = _load_netscape_jar(str(jar_path))
    names = {c.name for c in jar}
    assert {"PHPSESSID", "security"} <= names


def test_discover_credentials_parses_default_credential_evidence():
    events = [
        {"payload": {"summary": "Default credentials admin/password accepted on login.php"}},
        {"payload": {}},
    ]
    pairs = discover_credentials(events)
    assert any(u == "admin" and p == "password" for u, p in pairs)
