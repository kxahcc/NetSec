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
        # Structural shape only: a form with a submit control and no password
        # field, reachable without a session. The probe must not depend on one
        # product's wording.
        '<html><body><form method="post" action="/setup.php">'
        '<input type="text" name="db"><input type="submit" value="Install"></form></body></html>'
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


def test_setup_unauth_confirms_from_structure(stub_server):
    out = probe_setup_unauth(stub_server + "/setup.php")
    assert out.ok


def test_setup_unauth_rejects_a_login_form(stub_server):
    """A login form is authentication, not an unauthenticated installer."""

    import http.server as _http
    import threading as _threading

    class _LoginHandler(_http.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(
                b'<form><input type="text" name="u">'
                b'<input type="password" name="p"><input type="submit"></form>'
            )

    server = _http.ThreadingHTTPServer(("127.0.0.1", 0), _LoginHandler)
    _threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        out = probe_setup_unauth(f"http://127.0.0.1:{server.server_port}/setup.php")
        assert not out.ok
    finally:
        server.shutdown()
    assert out.markers == []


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


def test_a_malformed_ipv6_target_does_not_crash_the_probe_pass() -> None:
    """`ValueError: Invalid IPv6 URL` skipped a whole pass; a parser must not raise.

    Measured on the third acceptance run: the host capability-probe pass (and, through the
    same path, the report-writer's learning pass) failed with `Invalid IPv6 URL` because the
    target the model wrote had an unclosed bracket -- `urlsplit("http://[::1/x")` raises in
    Python, while `urlsplit("http://::1/x")` does not.
    """

    from netsec_control_plane.capability_probe_executor import (
        _is_page_url,
        _plausible_probe_url,
        _urlsplit,
    )

    for value in ("http://[::1/x", "http://[::1", "http://]", "http://["):
        assert _urlsplit(value) is None, value
        # The callers treat "not a URL I can read" as "not a usable target" instead of dying.
        assert _plausible_probe_url(value, ()) is False, value
        _is_page_url(value)

    assert _urlsplit("http://[::1]:9100/x") is not None
