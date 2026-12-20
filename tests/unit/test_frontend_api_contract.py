from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skills"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane import create_app  # noqa: E402
from tests.unit.runtime_v3_control_plane_support import runtime_v3_settings  # noqa: E402


ROOT = Path(__file__).resolve().parents[2]
def test_frontend_request_json_routes_exist_in_control_plane(tmp_path: Path) -> None:
    """Keep Web product controls tied to real FastAPI endpoints.

    The React app is allowed to hide advanced controls, but when a visible or
    advanced product control calls requestJson(), that path must be backed by a
    control-plane route. This catches cosmetic UI drift before Kali deployment.
    """

    frontend_routes = _frontend_request_json_routes(ROOT / "apps" / "web" / "src" / "api.ts")
    server_routes = _server_routes(tmp_path)

    missing = sorted(route for route in frontend_routes if route not in server_routes)

    assert not missing, "Frontend API route(s) are not served by the control plane: " + ", ".join(missing)
    assert "/runtime-v3/runs/{id}" in server_routes
    assert "/runtime-v3/projects/{id}" in server_routes


def _server_routes(tmp_path: Path) -> set[str]:
    app = create_app(settings=runtime_v3_settings(tmp_path))
    routes: set[str] = set()
    for path in app.openapi()["paths"]:
        routes.add(_normalize_route(path))
    return routes


def _frontend_request_json_routes(api_file: Path) -> set[str]:
    source = api_file.read_text(encoding="utf-8")
    routes: set[str] = set()
    cursor = 0
    while True:
        start = source.find("requestJson(", cursor)
        if start < 0:
            break
        literal_start = _skip_whitespace(source, start + len("requestJson("))
        if literal_start >= len(source) or source[literal_start] not in {"'", '"', "`"}:
            cursor = start + len("requestJson(")
            continue
        route, literal_end = _read_js_path_literal(source, literal_start)
        cursor = literal_end + 1
        if route.startswith("http"):
            continue
        routes.add(_normalize_frontend_route(route))
    return routes


def _skip_whitespace(source: str, offset: int) -> int:
    while offset < len(source) and source[offset].isspace():
        offset += 1
    return offset


def _read_js_path_literal(source: str, offset: int) -> tuple[str, int]:
    delimiter = source[offset]
    if delimiter != "`":
        end = offset + 1
        while end < len(source):
            if source[end] == "\\":
                end += 2
                continue
            if source[end] == delimiter:
                return source[offset + 1 : end], end
            end += 1
        raise AssertionError(f"Unterminated JS string literal starting at offset {offset}")

    out: list[str] = []
    index = offset + 1
    while index < len(source):
        char = source[index]
        if char == "\\":
            if index + 1 < len(source):
                out.append(source[index + 1])
            index += 2
            continue
        if char == "`":
            return "".join(out), index
        if char == "$" and index + 1 < len(source) and source[index + 1] == "{":
            expression, index = _read_template_expression(source, index + 2)
            expression = expression.strip()
            if expression.startswith("encodeURIComponent"):
                out.append("{id}")
            else:
                # A non-trivial template expression still occupies one dynamic
                # path segment. Treating it as empty hid valid catch-all routes
                # such as Skill package resources assembled with split/map/join.
                out.append("{id}")
            continue
        out.append(char)
        index += 1
    raise AssertionError(f"Unterminated JS template literal starting at offset {offset}")


def _read_template_expression(source: str, offset: int) -> tuple[str, int]:
    depth = 1
    index = offset
    out: list[str] = []
    string_delimiter: str | None = None
    while index < len(source):
        char = source[index]
        if string_delimiter:
            out.append(char)
            if char == "\\":
                if index + 1 < len(source):
                    out.append(source[index + 1])
                index += 2
                continue
            if char == string_delimiter:
                string_delimiter = None
            index += 1
            continue
        if char in {"'", '"', "`"}:
            string_delimiter = char
            out.append(char)
            index += 1
            continue
        if char == "{":
            depth += 1
            out.append(char)
            index += 1
            continue
        if char == "}":
            depth -= 1
            if depth == 0:
                return "".join(out), index + 1
            out.append(char)
            index += 1
            continue
        out.append(char)
        index += 1
    raise AssertionError(f"Unterminated JS template expression starting at offset {offset}")


def _normalize_frontend_route(route: str) -> str:
    # Template expressions appended directly to a literal path are optional
    # query-string builders (for example ``/events${query}``), not path
    # parameters. Dynamic path segments are always preceded by ``/``.
    route = re.sub(r"(?<!/)\{id\}", "", route)
    route = route.split("?", 1)[0]
    route = re.sub(r"/+", "/", route)
    return _normalize_route(route.rstrip("/") or "/")


def _normalize_route(route: str) -> str:
    return re.sub(r"\{[^}/]+\}", "{id}", route.rstrip("/") or "/")
