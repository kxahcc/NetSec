from __future__ import annotations

import sys
import time
from pathlib import Path
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from agent.core.tool_registry import ToolRegistry  # noqa: E402
from netsec_control_plane.web_traffic import (  # noqa: E402
    HttpRequestTemplate,
    IntruderMatchCondition,
    IntruderRequest,
    TemplateCreateRequest,
    WebTrafficStore,
    _bounded_response_preview,
    build_request,
    intelligence_from_request,
    run_intruder,
    url_allowed_by_scope,
)


class _FakeResponse:
    def __init__(self, status_code: int, text: str) -> None:
        self.status_code = status_code
        self.text = text
        self.content = text.encode("utf-8")
        self.headers = {}


class _FakeClient:
    """Deterministic stand-in for httpx.Client used by the intruder engine."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, str, dict, dict, str]] = []

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, object] | None = None,
        content: str | None = None,
        timeout: int | float | None = None,
        follow_redirects: bool = True,
    ) -> _FakeResponse:
        self.requests.append((method, url, headers or {}, params or {}, content or ""))
        query = parse_qs(urlparse(url).query)
        for key, value in (params or {}).items():
            if isinstance(value, (list, tuple)):
                query.setdefault(str(key), [str(item) for item in value])
            else:
                query.setdefault(str(key), [str(value)])
        value = (query.get("id") or [""])[0]
        if value == "boom":
            return _FakeResponse(500, "error boom")
        if value == "slow":
            time.sleep(0.25)
            return _FakeResponse(200, "ok slow")
        return _FakeResponse(200, "ok")

    def close(self) -> None:
        return


class _LongBodyClient(_FakeClient):
    def request(self, method: str, url: str, **kwargs) -> _FakeResponse:
        body = (
            ("A" * 6_000)
            + "\nuid=33(www-data) gid=33(www-data)\n"
            + ("B" * 6_000)
        )
        self.requests.append((method, url, kwargs.get("headers") or {}, kwargs.get("params") or {}, kwargs.get("content") or ""))
        return _FakeResponse(200, body)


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


def test_template_store_sets_content_type_for_body_encodings(tmp_path: Path) -> None:
    store = WebTrafficStore(tmp_path / "web-traffic.json")
    form = store.create_template(
        "eng-1",
        TemplateCreateRequest(
            method="POST",
            url="https://app.example.test/exec",
            body="ip=127.0.0.1&Submit=Submit",
            body_type="form",
        ),
    )

    assert form.headers["Content-Type"] == "application/x-www-form-urlencoded"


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


def test_response_preview_keeps_terminal_command_output() -> None:
    body = (
        ("A" * 6_000)
        + "\nuid=33(www-data) gid=33(www-data)\n"
        + ("B" * 6_000)
    )

    preview = _bounded_response_preview(
        body,
        limit=800,
        focus_regex=r"uid=\d+\(",
    )

    assert len(preview) <= 800
    assert "middle omitted" in preview
    assert "uid=33(www-data)" in preview


def test_intruder_regex_match_survives_long_response_capture() -> None:
    template = HttpRequestTemplate(
        template_id="t-long-output",
        engagement_id="eng-1",
        method="POST",
        url="https://app.example.test/exec",
        body="ip=127.0.0.1",
        body_type="form",
    )

    _, results, summary = run_intruder(
        template,
        insertion_point="form:ip",
        payloads=("127.0.0.1;id",),
        match_conditions=IntruderMatchCondition(regex=r"uid=\d+\("),
        client=_LongBodyClient(),
        timeout_seconds=10,
    )

    assert summary == "1 payloads, 1 matched"
    assert "regex" in results[0].match_flags
    assert "uid=33(www-data)" in results[0].response_preview


def test_build_request_accepts_body_parameter_alias_and_section_marker() -> None:
    form = HttpRequestTemplate(
        template_id="form-body-alias",
        engagement_id="eng-1",
        url="https://app.example.test/exec",
        body="ip=§&Submit=Submit",
        body_type="form",
    )

    _, _, _, body = build_request(
        form,
        payload="127.0.0.1;id",
        insertion_point="body:ip",
    )

    assert body == "ip=127.0.0.1%3Bid&Submit=Submit"


def test_build_request_materializes_cookie_field_into_the_cookie_header() -> None:
    template = HttpRequestTemplate(
        template_id="t-cookie-auth",
        engagement_id="eng-1",
        url="https://app.example.test/account",
        headers={"Cookie": "fixed=old; locale=en"},
        cookies={"PHPSESSID": "session-123", "fixed": "new"},
    )

    _, headers, _, _ = build_request(template)

    assert headers["Cookie"] == "fixed=new; locale=en; PHPSESSID=session-123"
    assert "Cookie" not in template.headers or template.headers["Cookie"] == "fixed=old; locale=en"


def test_run_intruder_evaluates_differential_match_conditions() -> None:
    template = HttpRequestTemplate(
        template_id="t-intruder",
        engagement_id="eng-1",
        url="https://app.example.test/search",
        query_params={"id": ["1"]},
    )
    client = _FakeClient()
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
    by_payload = {result.payload: result for result in results}
    assert by_payload["boom"].matched is True
    assert "status" in by_payload["boom"].match_flags
    assert "boolean_diff" in by_payload["boom"].match_flags
    assert by_payload["slow"].matched is True
    assert "time" in by_payload["slow"].match_flags
    assert by_payload["normal"].matched is False
    assert baseline["response_status"] == 200
    assert "3 payloads" in summary


def test_run_intruder_uses_headers_override_for_all_requests() -> None:
    template = HttpRequestTemplate(
        template_id="t-cookies",
        engagement_id="eng-1",
        url="https://app.example.test/search",
        query_params={"id": ["1"]},
    )
    client = _FakeClient()
    run_intruder(
        template,
        insertion_point="query:id",
        payloads=("one", "two"),
        match_conditions=IntruderMatchCondition(),
        client=client,
        timeout_seconds=5,
        headers_override={"Cookie": "cf_clearance=solved123"},
    )
    assert client.requests
    assert all("cf_clearance=solved123" in (headers.get("Cookie") or "") for _, _, headers, _, _ in client.requests)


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


def test_url_allowed_by_scope_accepts_direct_host_cidr_roots() -> None:
    assert url_allowed_by_scope(
        "http://127.0.0.1:9100/vulnerabilities/csrf/",
        allowed_roots=("127.0.0.1/32",),
        denied_patterns=(),
    )
    assert not url_allowed_by_scope(
        "http://127.0.0.2:9100/vulnerabilities/csrf/",
        allowed_roots=("127.0.0.1/32",),
        denied_patterns=(),
    )


def test_url_allowed_by_scope_accepts_paths_under_a_full_url_root() -> None:
    roots = ("http://127.0.0.1:19100/login.php",)

    assert url_allowed_by_scope(
        "http://127.0.0.1:19100/vulnerabilities/upload/",
        allowed_roots=roots,
        denied_patterns=(),
    )
    assert not url_allowed_by_scope(
        "http://127.0.0.2:19100/vulnerabilities/upload/",
        allowed_roots=roots,
        denied_patterns=(),
    )


def test_web_traffic_tools_registered_in_registry() -> None:
    registry = ToolRegistry.from_file(
        Path(__file__).resolve().parents[2] / "configs" / "shared" / "tool-registry.yaml"
    )
    replay = registry.get("http_replay")
    assert replay is not None
    assert replay.category == "web_validation"
    intruder = registry.get("http_intruder")
    assert intruder is not None
    schema = intruder.input_schema or {}
    assert "payloads" in schema
    assert "insertion_point" in schema
