from __future__ import annotations

from agent.core.parsers import parse_curl_headers


def test_curl_parser_keeps_full_body_forms_not_only_preview_text() -> None:
    raw = (
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/html; charset=UTF-8\r\n"
        "\r\n"
        "<html><body>"
        + ("<p>filler</p>" * 140)
        + "<form method='post' action='/token-lab'>"
        "<button type='submit' name='Generate' value='Generate'>Generate</button>"
        "</form></body></html>"
    )

    response = parse_curl_headers(raw)[0]

    assert "Generate" not in response["body_preview"]
    assert response["forms"] == [
        {
            "action": "/token-lab",
            "method": "POST",
            "fields": [
                {
                    "name": "Generate",
                    "type": "operation",
                    "required": False,
                    "value": "Generate",
                }
            ],
        }
    ]


def test_curl_parser_marks_a_followed_login_redirect_as_not_protected_content() -> None:
    raw = (
        "HTTP/1.1 302 Found\r\n"
        "Location: login.php\r\n"
        "Content-Length: 0\r\n"
        "\r\n"
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/html\r\n"
        "\r\n"
        "<form><input name='username'><input type='password' name='password'></form>"
    )

    response = parse_curl_headers(raw)[0]

    assert response["auth_redirect_observed"] is True
    assert response["response_chain"] == [
        {
            "status": 302,
            "location": "login.php",
            "redirects_to_auth": True,
        },
        {
            "status": 200,
            "location": "",
            "redirects_to_auth": False,
        },
    ]
