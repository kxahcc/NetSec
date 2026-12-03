"""Input-point extraction (design review 03 §4.2).

Stage 1 must model *where a value can be supplied* from observed facts, so
hypotheses stop being guessed from field mappings and path names.  These tests
pin the three sources and the identity rule.
"""

from __future__ import annotations

from netsec_web_intel_agent.surface_inputs import (
    BODY_FORM,
    QUERY,
    UPLOAD,
    build_input_inventory,
    inputs_from_form_snapshot,
    inputs_from_html,
    inputs_from_url,
)


def test_query_parameters_become_input_points() -> None:
    found = inputs_from_url("http://host.example/item?id=7&name=&flag=1", source_ref="ev1")
    assert {(item.name, item.location, item.method) for item in found} == {
        ("id", QUERY, "GET"),
        ("name", QUERY, "GET"),
        ("flag", QUERY, "GET"),
    }
    assert all(item.endpoint == "http://host.example/item" for item in found)
    assert all(item.source_ref == "ev1" for item in found)


def test_polluted_response_preview_is_not_an_input_name() -> None:
    found = inputs_from_url(
        "http://host.example/item?...%5Btruncated%5D%0AHTTP/1.1%20200%20OK=value",
        source_ref="ev-polluted",
    )
    assert found == ()

    html = """
    <form method="post">
      <input name="...[truncated]
HTTP/1.1 200 OK">
      <input name="utc">
    </form>
    """
    names = {
        item.name
        for item in inputs_from_html(html, endpoint="http://host.example/form")
    }
    assert names == {"utc"}


def test_form_fields_method_action_and_upload() -> None:
    html = """
    <html><body>
      <form action="/submit" method="post" enctype="multipart/form-data">
        <input type="text" name="title" required>
        <input type="hidden" name="csrf_token" value="abc">
        <input type="file" name="attachment">
        <input type="submit" name="commit" value="Save">
      </form>
    </body></html>
    """
    found = inputs_from_html(html, endpoint="http://host.example/form.php", source_ref="ev2")
    by_name = {item.name: item for item in found}
    assert by_name["title"].location == BODY_FORM
    assert by_name["title"].method == "POST"
    assert by_name["title"].required is True
    assert by_name["title"].endpoint == "http://host.example/submit"
    assert by_name["csrf_token"].is_token is True
    assert by_name["attachment"].location == UPLOAD
    assert by_name["commit"].declared_type == "submit"


def test_form_without_action_targets_the_document() -> None:
    found = inputs_from_html(
        "<form method='post'><input name='q'></form>",
        endpoint="http://host.example/search",
    )
    assert found[0].endpoint == "http://host.example/search"
    assert found[0].method == "POST"


def test_action_only_form_is_preserved_as_an_operation_surface() -> None:
    found = inputs_from_html(
        "<form method='post'><input type='hidden' name='user_token' value='n'>"
        "<button type='submit' name='Generate'>Generate</button></form>",
        endpoint="http://host.example/session-lab",
    )

    operation = next(item for item in found if item.name == "Generate")
    assert operation.declared_type == "operation"
    assert operation.location == BODY_FORM


def test_live_browser_form_snapshot_preserves_dynamic_fields_and_upload_semantics() -> None:
    found = inputs_from_form_snapshot(
        (
            {
                "action": "/api/profile",
                "method": "POST",
                "enctype": "multipart/form-data",
                "fields": [
                    {"name": "display_name", "type": "text", "required": True},
                    {"name": "csrf_token", "type": "hidden", "value": "nonce"},
                    {"name": "avatar", "type": "file"},
                    {"name": "Save", "type": "submit"},
                ],
            },
        ),
        endpoint="http://host.example/profile",
        source_ref="ev-browser-dom",
    )

    by_name = {item.name: item for item in found}
    assert by_name["display_name"].endpoint == "http://host.example/api/profile"
    assert by_name["display_name"].required is True
    assert by_name["csrf_token"].is_token is True
    assert by_name["avatar"].location == UPLOAD
    assert "Save" not in by_name


def test_inventory_dedupes_by_unit_key() -> None:
    inventory = build_input_inventory(
        urls=["http://host.example/item?id=1"],
        documents=[
            (
                "http://host.example/form",
                "<form action='/item' method='get'><input name='id'></form>",
            )
        ],
        source_ref="ev3",
    )
    keys = [item.unit_key for item in inventory]
    assert len(keys) == len(set(keys)), "the same field must not be counted twice"
    assert len(inventory) == 1
    assert inventory[0].location == QUERY


def test_get_form_fields_use_query_identity() -> None:
    found = inputs_from_html(
        "<form action='/item' method='get'><input name='id'></form>",
        endpoint="http://host.example/form",
    )

    assert [(item.method, item.location, item.name) for item in found] == [
        ("GET", QUERY, "id")
    ]


def test_documents_without_forms_produce_nothing() -> None:
    assert inputs_from_html("<html><body>static</body></html>", endpoint="http://h/") == ()


def test_oversized_document_is_truncated_and_says_so() -> None:
    """A multi-megabyte page must not be parsed unbounded, and the inventory
    must admit that it only saw part of it."""

    from netsec_web_intel_agent.surface_inputs import MAX_HTML_PARSE_CHARS

    html = "<form method='post'><input name='a'></form>" + ("x" * (MAX_HTML_PARSE_CHARS + 10))
    found = inputs_from_html(html, endpoint="http://h/big")
    names = {item.name for item in found}
    assert "a" in names
    assert "__truncated_document__" in names


def test_json_body_fields_are_flattened() -> None:
    from netsec_web_intel_agent.surface_inputs import BODY_JSON, inputs_from_json_body

    found = inputs_from_json_body(
        '{"user": {"email": "a@b", "roles": ["admin"]}, "note": "x"}',
        endpoint="http://h/api/users",
        method="post",
    )
    names = {item.name for item in found}
    assert {"user.email", "user.roles[]", "note"} <= names
    assert all(item.location == BODY_JSON and item.method == "POST" for item in found)


def test_cookies_are_input_points() -> None:
    from netsec_web_intel_agent.surface_inputs import COOKIE, inputs_from_cookies

    raw = "HTTP/1.1 302 Found\r\nSet-Cookie: SESSIONID=abc; Path=/\r\nSet-Cookie: role=guest; Path=/\r\n"
    found = inputs_from_cookies(raw, endpoint="http://h/login")
    assert {(item.name, item.location) for item in found} == {
        ("SESSIONID", COOKIE),
        ("role", COOKIE),
    }


def test_path_identifiers_are_input_points() -> None:
    from netsec_web_intel_agent.surface_inputs import PATH_PARAM, inputs_from_path

    found = inputs_from_path("http://h/orders/1042/items", source_ref="ev")
    assert [(item.location, item.sample) for item in found] == [(PATH_PARAM, "1042")]
    assert inputs_from_path("http://h/orders/items") == ()
