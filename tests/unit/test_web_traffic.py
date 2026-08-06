from __future__ import annotations

import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.web_traffic import (  # noqa: E402
    HttpRequestTemplate,
    IntruderMatchCondition,
    IntruderRequest,
    TemplateCreateRequest,
    WebTrafficStore,
    build_request,
    intelligence_from_request,
    run_intruder,
    url_allowed_by_scope,
)


class _ProbeHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        query = parse_qs(urlparse(self.path).query)
        value = (query.get("id") or [""])[0]
        if value == "boom":
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b"error boom")
        elif value == "slow":
            time.sleep(0.25)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok slow")
        else:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def _start_server() -> tuple[ThreadingHTTPServer, str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _ProbeHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def test_intelligence_extracts_params_markers_and_insertion_points() -> None:
    intelligence = intelligence_from_request(
        url="https://app.example.test/login?user=admin&user=root&id=1",
        method="POST",
        headers={"cookie": "session=abc123", "content-type": "application/json"},
        body='{"password":"x","role":"user"}',
        response_status=403,
        response_length=1234,
        summary="waf challenge blocked",
        failure_category="waf_blocked",
    )
    assert intelligence.params["user"] == ["admin", "root"]
    assert intelligence.params["id"] == ["1"]
    assert intelligence.cookies == {"session": "abc123"}
    assert "login" in intelligence.auth_markers
    assert "waf" in intelligence.waf_markers or "challenge" in intelligence.waf_markers
    assert "json:password" in intelligence.insertion_points
    assert intelligence.response_status == 403


def test_template_store_roundtrip(tmp_path: Path) -> None:
    store = WebTrafficStore(tmp_path / "web-traffic.json")
    template = store.create_template(
        "eng-1",
        TemplateCreateRequest(
            label="login query",
            method="POST",
            url="https://app.example.test/login",
            headers={"content-type": "application/json"},
            query_params={"redirect": ["/home"]},
            body='{"user":"admin"}',
            body_type="json",
        ),
    )
    assert store.get_template("eng-1", template.template_id) is not None
    assert len(store.list_templates("eng-1")) == 1
    assert store.list_templates("eng-2") == ()


def test_build_request_substitutes_all_insertion_point_kinds() -> None:
    template = HttpRequestTemplate(
        template_id="t",
        engagement_id="eng-1",
        url="https://app.example.test/item?x=1",
        headers={"X-Test": "orig"},
        query_params={"id": ["1"], "keep": ["yes"]},
        body='{"name":"orig"}',
        body_type="json",
    )
    url, headers, params, body = build_request(template, payload="pwn", insertion_point="query:id")
    assert params["id"] == ["pwn"]
    assert params["keep"] == ["yes"]

    _, _, _, body = build_request(template, payload="pwn", insertion_point="json:name")
    assert '"name": "pwn"' in body

    _, headers, _, _ = build_request(template, payload="1.2.3.4", insertion_point="header:X-Forwarded-For")
    assert headers["X-Forwarded-For"] == "1.2.3.4"

    raw = HttpRequestTemplate(
        template_id="t2",
        engagement_id="eng-1",
        url="https://app.example.test/echo",
        body="prefix {payload} suffix",
        body_type="raw",
    )
    _, _, _, body = build_request(raw, payload="abc", insertion_point="body")
    assert body == "prefix abc suffix"

    path_tpl = HttpRequestTemplate(
        template_id="t3",
        engagement_id="eng-1",
        url="https://app.example.test/download/{payload}",
    )
    url, _, _, _ = build_request(path_tpl, payload="a b", insertion_point="path")
    assert url == "https://app.example.test/download/a%20b"


def test_run_intruder_evaluates_differential_match_conditions() -> None:
    server, base_url = _start_server()
    try:
        template = HttpRequestTemplate(
            template_id="t-intruder",
            engagement_id="eng-1",
            url=f"{base_url}/search",
            query_params={"id": ["1"]},
        )
        client = httpx.Client(timeout=5, follow_redirects=True)
        try:
            baseline, results, summary = run_intruder(
                template,
                insertion_point="query:id",
                payloads=("normal", "boom", "slow"),
                match_conditions=IntruderMatchCondition(
                    status_codes=(500,),
                    time_ratio_gt=1.5,
                    boolean_diff=True,
                    length_delta_threshold=10,
                ),
                client=client,
                timeout_seconds=5,
            )
        finally:
            client.close()
        by_payload = {result.payload: result for result in results}
        assert by_payload["boom"].matched is True
        assert "status" in by_payload["boom"].match_flags
        assert "boolean_diff" in by_payload["boom"].match_flags
        assert by_payload["slow"].matched is True
        assert "time" in by_payload["slow"].match_flags
        assert by_payload["normal"].matched is False
        assert baseline["response_status"] == 200
        assert "3 payloads" in summary
    finally:
        server.shutdown()
        server.server_close()


def test_intruder_run_store_persistence(tmp_path: Path) -> None:
    store = WebTrafficStore(tmp_path / "web-traffic.json")
    store.create_template(
        "eng-1",
        TemplateCreateRequest(url="https://app.example.test/", method="GET"),
    )
    template = store.list_templates("eng-1")[0]
    run = store.create_run(
        "eng-1",
        IntruderRequest(
            template_id=template.template_id,
            insertion_point="query:id",
            payloads=("a", "b"),
        ),
    )
    completed = store.finish_run(
        run,
        baseline={"response_status": 200},
        results=(),
        status="completed",
        summary="done",
    )
    assert store.get_run("eng-1", run.run_id) is not None
    assert store.get_run("eng-1", run.run_id) is not None and completed.status == "completed"
    assert len(store.list_runs("eng-1")) == 1


def test_url_allowed_by_scope_guards_targets() -> None:
    roots = ("app.example.test", "10.0.0.5")
    assert url_allowed_by_scope(
        "https://app.example.test/api",
        allowed_roots=roots,
        denied_patterns=(),
    )
    assert url_allowed_by_scope(
        "http://sub.app.example.test/x",
        allowed_roots=roots,
        denied_patterns=(),
    )
    assert not url_allowed_by_scope(
        "https://evil.test/",
        allowed_roots=roots,
        denied_patterns=(),
    )
    assert not url_allowed_by_scope(
        "https://app.example.test/admin",
        allowed_roots=roots,
        denied_patterns=(r"/admin",),
    )
