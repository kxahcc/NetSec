from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "api"))
sys.path.insert(0, str(ROOT / "services" / "web-intel-agent"))

from netsec_control_plane.surface_discovery import discover_surface_observations  # noqa: E402


HTML = b"""<!doctype html>
<html><body>
  <a href="/vulnerabilities/sqli/?id=1&Submit=Submit">SQL</a>
  <a href="/vulnerabilities/exec/">Command</a>
  <a href="/static/app.js">script</a>
  <a href="https://outside.example/collect">outside</a>
  <a href="/logout.php">Logout</a>
  <form action="/vulnerabilities/upload/" method="post" enctype="multipart/form-data">
    <input type="file" name="uploaded">
    <input type="hidden" name="user_token" value="secret">
    <input type="submit" name="Upload" value="Upload">
  </form>
  <script>const graphqlEndpoint = "/api/graphql";</script>
</body></html>"""


def test_tool_bytes_extend_the_same_origin_surface_inventory() -> None:
    result = {
        "tool_id": "curl_http_probe",
        "status": "success",
        "request_arguments": {"url": "http://target.test/index.php"},
        "evidence_refs": ["ev-index"],
        "artifact_refs": {"workflow_stdout": "artifacts/index.txt"},
    }

    found = discover_surface_observations(
        result,
        target="http://target.test/",
        read_bytes=lambda uri: HTML if uri == "artifacts/index.txt" else None,
    )

    endpoints = {row["endpoint"] for row in found["discovered_endpoints"]}
    assert endpoints == {
        "http://target.test/vulnerabilities/sqli/",
        "http://target.test/vulnerabilities/exec/",
        "http://target.test/vulnerabilities/upload/",
        "http://target.test/api/graphql",
    }
    inputs = {
        (row["endpoint"], row["method"], row["location"], row["name"], row["source_ref"])
        for row in found["discovered_input_points"]
    }
    assert (
        "http://target.test/vulnerabilities/sqli/",
        "GET",
        "query",
        "id",
        "ev-index",
    ) in inputs
    assert (
        "http://target.test/vulnerabilities/upload/",
        "POST",
        "upload",
        "uploaded",
        "ev-index",
    ) in inputs
    assert all(row["endpoint"].startswith("http://target.test/") for row in found["discovered_input_points"])
    assert not any(row["name"] == "Upload" for row in found["discovered_input_points"])
    assert "http://target.test/logout" not in endpoints


def test_failed_tool_output_cannot_expand_attack_surface() -> None:
    found = discover_surface_observations(
        {
            "tool_id": "curl_http_probe",
            "status": "failed",
            "request_arguments": {"url": "http://target.test/"},
            "artifact_refs": {"workflow_stdout": "artifacts/index.txt"},
        },
        target="http://target.test/",
        read_bytes=lambda _uri: HTML,
    )

    assert found == {"discovered_endpoints": [], "discovered_input_points": []}


def test_action_only_form_remains_a_reviewable_operation_surface() -> None:
    html = (
        b"<html><body><form method='post'>"
        b"<input type='hidden' name='user_token' value='n'>"
        b"<button type='submit' name='Generate'>Generate</button>"
        b"</form></body></html>"
    )
    found = discover_surface_observations(
        {
            "tool_id": "curl_http_probe",
            "status": "success",
            "request_arguments": {"url": "http://target.test/session-lab"},
            "evidence_refs": ["ev-session-lab"],
            "artifact_refs": {"workflow_stdout": "artifacts/session-lab.txt"},
        },
        target="http://target.test/",
        read_bytes=lambda _uri: html,
    )

    operation = next(
        row
        for row in found["discovered_input_points"]
        if row["name"] == "Generate"
    )
    assert operation["endpoint"] == "http://target.test/session-lab"
    assert operation["method"] == "POST"
    assert operation["declared_type"] == "operation"


def test_browser_dom_snapshot_inventories_javascript_created_forms() -> None:
    found = discover_surface_observations(
        {
            "tool_id": "browser_verify",
            "status": "success",
            "request_arguments": {
                "url": "http://target.test/app/profile",
                "method": "GET",
            },
            "evidence_refs": ["ev-browser-dom"],
            "payload": {
                "final_url": "http://target.test/app/profile",
                "forms": [
                    {
                        "action": "/api/avatar",
                        "method": "POST",
                        "enctype": "multipart/form-data",
                        "fields": [
                            {"name": "avatar", "type": "file"},
                            {"name": "description", "type": "textarea"},
                            {"name": "csrf_token", "type": "hidden", "value": "nonce"},
                        ],
                    }
                ],
            },
        },
        target="http://target.test/",
    )

    units = {
        (row["endpoint"], row["method"], row["location"], row["name"])
        for row in found["discovered_input_points"]
    }
    assert (
        "http://target.test/api/avatar",
        "POST",
        "upload",
        "avatar",
    ) in units
    assert (
        "http://target.test/api/avatar",
        "POST",
        "body_form",
        "description",
    ) in units
    assert any(row["is_token"] and row["name"] == "csrf_token" for row in found["discovered_input_points"])


def test_json_escaped_html_does_not_create_quote_shaped_surface_objects() -> None:
    escaped = HTML.decode("utf-8").replace('"', '\\"').replace("/", "\\/")
    found = discover_surface_observations(
        {
            "tool_id": "resource_read",
            "status": "success",
            "request_arguments": {"url": "http://target.test/index.php"},
            "evidence_refs": ["ev-escaped"],
            "payload": {"output": escaped},
        },
        target="http://target.test/",
    )

    endpoints = {row["endpoint"] for row in found["discovered_endpoints"]}
    names = {row["name"] for row in found["discovered_input_points"]}

    assert "http://target.test/vulnerabilities/upload/" in endpoints
    assert "uploaded" in names
    assert not any("\\" in value or '"' in value for value in endpoints | names)


def test_a_reflected_url_payload_is_not_promoted_to_a_discovered_endpoint() -> None:
    reflected = "http://target.test/vulnerabilities/csp/cspmark7q"
    found = discover_surface_observations(
        {
            "tool_id": "curl_http_probe",
            "status": "success",
            "request_arguments": {
                "url": (
                    "http://target.test/vulnerabilities/csp/"
                    "?include=http%3A%2F%2Ftarget.test%2Fvulnerabilities%2Fcsp%2Fcspmark7q"
                ),
            },
            "evidence_refs": ["ev-csp"],
            "payload": {"output": f"<pre>{reflected}</pre>"},
        },
        target="http://target.test/",
    )

    assert not any(
        row["endpoint"].endswith("/cspmark7q")
        for row in found["discovered_endpoints"]
    )


def test_unresolved_marker_route_is_not_promoted_to_a_discovered_endpoint() -> None:
    found = discover_surface_observations(
        {
            "tool_id": "curl_http_probe",
            "status": "success",
            "request_arguments": {"url": "http://target.test/render"},
            "evidence_refs": ["ev-marker"],
            "payload": {"output": "<script src='OUTPUTMARKER'></script>"},
        },
        target="http://target.test/",
    )

    assert found["discovered_endpoints"] == []


def test_numbered_lowercase_reflected_marker_is_not_promoted() -> None:
    found = discover_surface_observations(
        {
            "tool_id": "curl_http_probe",
            "status": "success",
            "request_arguments": {"url": "http://target.test/render"},
            "evidence_refs": ["ev-marker-lower"],
            "payload": {"output": "<script src='r117cspmarker'></script>"},
        },
        target="http://target.test/",
    )

    assert found["discovered_endpoints"] == []


def test_lowercase_real_route_named_marker_is_not_treated_as_a_placeholder() -> None:
    found = discover_surface_observations(
        {
            "tool_id": "curl_http_probe",
            "status": "success",
            "request_arguments": {"url": "http://target.test/"},
            "evidence_refs": ["ev-marker-route"],
            "payload": {"output": "<a href='/marker'>real route</a>"},
        },
        target="http://target.test/",
    )

    assert any(
        row["endpoint"] == "http://target.test/marker"
        for row in found["discovered_endpoints"]
    )


def test_a_non_reflected_absolute_api_url_remains_a_surface_fact() -> None:
    found = discover_surface_observations(
        {
            "tool_id": "curl_http_probe",
            "status": "success",
            "request_arguments": {"url": "http://target.test/"},
            "evidence_refs": ["ev-api"],
            "payload": {"output": "API documentation: http://target.test/api/v1/status"},
        },
        target="http://target.test/",
    )

    assert any(
        row["endpoint"] == "http://target.test/api/v1/status"
        for row in found["discovered_endpoints"]
    )


def test_a_short_controlled_value_does_not_hide_a_longer_real_url() -> None:
    found = discover_surface_observations(
        {
            "tool_id": "curl_http_probe",
            "status": "success",
            "request_arguments": {
                "url": "http://target.test/?status=status",
            },
            "evidence_refs": ["ev-status"],
            "payload": {"output": "API documentation: http://target.test/api/status"},
        },
        target="http://target.test/",
    )

    assert any(
        row["endpoint"] == "http://target.test/api/status"
        for row in found["discovered_endpoints"]
    )


def test_local_artifact_paths_do_not_become_target_endpoints() -> None:
    found = discover_surface_observations(
        {
            "tool_id": "kali_bash_exec",
            "status": "success",
            "request_arguments": {"command": "curl http://target.test/"},
            "evidence_refs": ["ev-local-path"],
            "payload": {
                "output": (
                    'artifact="/home/kali/netsec/artifacts/runs/aw-host_pentest/'
                    'evidence/000001.curl_http_probe.stdout.txt"'
                )
            },
        },
        target="http://target.test/",
    )

    assert found["discovered_endpoints"] == []
    assert found["discovered_input_points"] == []


def test_tool_local_filesystem_routes_are_not_target_surface() -> None:
    found = discover_surface_observations(
        {
            "tool_id": "resource_read",
            "status": "success",
            "request_arguments": {"uri": "runtime/evidence/page.html"},
            "evidence_refs": ["ev-local-routes"],
            "payload": {
                "content": """
                <a href="/usr/bin/bash">binary</a>
                <a href="/home/kali/.local/share/sqlmap/output/results.csv">sqlmap</a>
                <a href="/home/kali/netsec/skills/example/SKILL.md">skill</a>
                <a href="/home/dashboard">legitimate application route</a>
                """
            },
        },
        target="http://target.test/",
        read_bytes=lambda _uri: None,
    )

    endpoints = {row["endpoint"] for row in found["discovered_endpoints"]}
    assert endpoints == {"http://target.test/home/dashboard"}


def test_shell_output_only_contributes_explicit_absolute_target_urls() -> None:
    found = discover_surface_observations(
        {
            "tool_id": "kali_bash_exec",
            "status": "success",
            "request_arguments": {"command": "printf '%s' /usr/bin/bash"},
            "evidence_refs": ["ev-shell"],
            "payload": {
                "stdout": (
                    "/usr/bin/bash\n"
                    "/tmp/nst_csrf_poc.html\n"
                    "/%s\n"
                    "http://target.test/real-endpoint\n"
                    "http://outside.test/not-in-scope\n"
                )
            },
        },
        target="http://target.test/",
    )

    assert found["discovered_endpoints"] == [
        {
            "endpoint": "http://target.test/real-endpoint",
            "method": "GET",
            "source_ref": "ev-shell",
            "tool_id": "kali_bash_exec",
        }
    ]


def test_script_fragments_are_not_canonicalized_as_endpoints() -> None:
    found = discover_surface_observations(
        {
            "tool_id": "curl_http_probe",
            "status": "success",
            "request_arguments": {"url": "http://target.test/csp/"},
            "evidence_refs": ["ev-script"],
            "payload": {"text": '<a href="/<script>alert(1)</script>">bad anchor</a>'},
        },
        target="http://target.test/",
    )

    assert all("<" not in row["endpoint"] and ">" not in row["endpoint"] for row in found["discovered_endpoints"])


def test_payload_and_filesystem_paths_do_not_become_live_surface_debt() -> None:
    found = discover_surface_observations(
        {
            "tool_id": "browser_verify",
            "status": "success",
            "request_arguments": {
                "url": "http://target.test/vulnerabilities/xss_d/?default=x",
            },
            "evidence_refs": ["ev-route-noise"],
            "payload": {
                "text_sample": """
                <a href="/vulnerabilities/xss_d/x">reflected value</a>
                <a href="/etc/passwd">local file</a>
                <a href="vulnerabilities/captcha/">ambiguous relative</a>
                <a href="/vulnerabilities/captcha/">real module</a>
                setup.php (human description, not part of the URL)
                """
            },
        },
        target="http://target.test/",
    )

    assert {row["endpoint"] for row in found["discovered_endpoints"]} == {
        "http://target.test/vulnerabilities/captcha/"
    }


def test_short_route_is_kept_when_it_is_not_a_request_echo() -> None:
    found = discover_surface_observations(
        {
            "tool_id": "browser_verify",
            "status": "success",
            "request_arguments": {
                "url": "http://target.test/home?sort=ascending",
            },
            "evidence_refs": ["ev-short-route"],
            "payload": {
                "text_sample": '<a href="/x">Short canonical route</a>',
            },
        },
        target="http://target.test/",
    )

    assert {row["endpoint"] for row in found["discovered_endpoints"]} == {
        "http://target.test/x"
    }


def test_repeated_route_name_is_kept_when_it_is_not_a_relative_base_echo() -> None:
    found = discover_surface_observations(
        {
            "tool_id": "browser_verify",
            "status": "success",
            "request_arguments": {"url": "http://target.test/docs"},
            "evidence_refs": ["ev-nested-api-route"],
            "payload": {
                "text_sample": '<a href="/api/v1/api">API v1 administration</a>',
            },
        },
        target="http://target.test/",
    )

    assert {row["endpoint"] for row in found["discovered_endpoints"]} == {
        "http://target.test/api/v1/api"
    }


def test_no_slash_module_base_does_not_create_duplicate_vulnerability_root() -> None:
    found = discover_surface_observations(
        {
            "tool_id": "web_login_form",
            "status": "success",
            "request_arguments": {
                "url": "http://target.test/vulnerabilities/brute",
            },
            "evidence_refs": ["ev-brute-menu"],
            "payload": {
                "text_sample": (
                    '<a href="vulnerabilities/captcha/">Insecure CAPTCHA</a>'
                ),
            },
        },
        target="http://target.test/",
    )

    assert not any(
        row["endpoint"] == "http://target.test/vulnerabilities/vulnerabilities/captcha"
        for row in found["discovered_endpoints"]
    )


def test_html_artifact_without_an_http_source_does_not_bind_forms_to_the_root() -> None:
    form_page = """
    <html><body>
      <form action="#" method="post">
        <textarea name="mtxMessage"></textarea>
        <input type="file" name="uploaded">
      </form>
    </body></html>
    """

    found = discover_surface_observations(
        {
            "tool_id": "resource_read",
            "status": "success",
            "request_arguments": {
                "uri": "artifacts/runs/aw-host_pentest/evidence/000001.stdout.txt"
            },
            "evidence_refs": ["ev-artifact"],
            "payload": {"content": form_page},
        },
        target="http://target.test/login.php",
    )

    assert found["discovered_input_points"] == []


def test_redirected_form_is_bound_to_the_final_url_not_the_protected_route() -> None:
    redirected_login = """<!doctype html>
    <html><body>
      <form action="login.php" method="post">
        <input type="text" name="username">
        <input type="password" name="password">
        <input type="hidden" name="user_token" value="token">
      </form>
    </body></html>"""
    result = {
        "tool_id": "curl_http_probe",
        "status": "success",
        "request_arguments": {
            "url": "http://target.test/vulnerabilities/sqli/",
        },
        "summary": (
            "HTTP/1.1 302 Found\r\n"
            "Location: ../../login.php\r\n\r\n"
            "HTTP/1.1 200 OK\r\n"
        ),
        "evidence_refs": ["ev-redirect"],
        "artifact_refs": {"workflow_stdout": "artifacts/redirect.txt"},
    }

    found = discover_surface_observations(
        result,
        target="http://target.test/",
        read_bytes=lambda uri: redirected_login.encode() if uri == "artifacts/redirect.txt" else None,
    )

    login_inputs = {
        (row["endpoint"], row["name"])
        for row in found["discovered_input_points"]
        if row["name"] in {"username", "password", "user_token"}
    }
    assert login_inputs == {
        ("http://target.test/login.php", "username"),
        ("http://target.test/login.php", "password"),
        ("http://target.test/login.php", "user_token"),
    }
    assert not any(
        row["endpoint"] == "http://target.test/vulnerabilities/sqli/login.php"
        for row in found["discovered_input_points"]
    )


def test_aggregate_transaction_artifacts_do_not_bind_forms_to_one_stage_url() -> None:
    html = b"""
    <html><body>
      <form action="login.php" method="post">
        <input name="username">
        <input type="password" name="password">
      </form>
    </body></html>
    """
    found = discover_surface_observations(
        {
            "tool_id": "http_state_change_workflow",
            "status": "success",
            "request_arguments": {
                "change": {"url": "http://target.test/vulnerabilities/csrf/"},
                "rollback": {"url": "http://target.test/vulnerabilities/csrf/"},
                "readback": {"url": "http://target.test/vulnerabilities/csrf/"},
            },
            "evidence_refs": ["ev-workflow"],
            "artifact_refs": {"workflow_stdout": "artifacts/workflow.txt"},
        },
        target="http://target.test/",
        read_bytes=lambda uri: html if uri == "artifacts/workflow.txt" else None,
    )

    assert found["discovered_input_points"] == []


def test_transaction_phase_links_and_forms_use_their_own_request_urls() -> None:
    found = discover_surface_observations(
        {
            "tool_id": "http_state_change_workflow",
            "status": "success",
            "request_arguments": {
                "baseline": {
                    "url": "http://target.test/hackable/uploads/",
                    "method": "GET",
                },
                "change": {
                    "url": "http://target.test/vulnerabilities/upload/",
                    "method": "POST",
                },
            },
            "payload": {
                "baseline": {
                    "url": "http://target.test/hackable/uploads/",
                    "method": "GET",
                    "status": 200,
                    "body": (
                        "<html><head><title>Index of /hackable/uploads</title></head>"
                        "<body><a href=\"/hackable/\">Parent Directory</a>"
                        "<a href=\"/hackable/uploads/\">uploads</a></body></html>"
                    ),
                },
                "change": {
                    "url": "http://target.test/vulnerabilities/upload/",
                    "method": "POST",
                    "status": 200,
                    "body": (
                        "<html><body><form action=\"/vulnerabilities/upload/\" "
                        "method=\"post\"><input type=\"file\" name=\"uploaded\">"
                        "</form></body></html>"
                    ),
                },
            },
            "evidence_refs": ["ev-transaction-surface"],
        },
        target="http://target.test/",
    )

    endpoints = {row["endpoint"] for row in found["discovered_endpoints"]}
    assert "http://target.test/hackable/" in endpoints
    assert "http://target.test/hackable/uploads/" in endpoints
    inputs = {
        (row["endpoint"], row["method"], row["location"], row["name"])
        for row in found["discovered_input_points"]
    }
    assert (
        "http://target.test/vulnerabilities/upload/",
        "POST",
        "upload",
        "uploaded",
    ) in inputs


def test_response_cookies_and_object_path_ids_enter_the_same_inventory() -> None:
    found = discover_surface_observations(
        {
            "tool_id": "curl_http_probe",
            "status": "success",
            "request_arguments": {"url": "http://target.test/orders/1042"},
            "summary": (
                "HTTP/1.1 200 OK\r\n"
                "Set-Cookie: SESSIONID=abc; Path=/\r\n\r\n"
                "<a href='/orders/2048'>next order</a>"
            ),
            "evidence_refs": ["ev-path-cookie"],
        },
        target="http://target.test/",
    )

    units = {
        (row["endpoint"], row["name"], row["location"], row.get("sample"))
        for row in found["discovered_input_points"]
    }
    assert ("http://target.test/orders/1042", "path_id", "path", "1042") in units
    assert ("http://target.test/orders/2048", "path_id", "path", "2048") in units
    assert ("http://target.test/orders/1042", "SESSIONID", "cookie", "") in units
