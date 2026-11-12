"""Structural input classification shared by the ledger and Host loop.

The platform may classify what a form control *is* from observed HTML.  It must
not decide what vulnerability it carries.  These predicates therefore only
separate non-data controls from proof-relevant input units.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from urllib.parse import urlparse


_CONTEXT_ONLY_NAMES = frozenset(
    {
        "authenticity_token",
        "csrftoken",
        "csrf_token",
        "_token",
        "user_token",
        "seclev_submit",
        "max_file_size",
        "login",
        "submit",
        "step",
        "phpids",
    }
)
_RESPONSE_HEADER_NAMES = frozenset(
    {
        "content-length",
        "content-security-policy",
        "content-type",
        "date",
        "server",
        "set-cookie",
        "strict-transport-security",
        "x-content-type-options",
        "x-frame-options",
        "x-powered-by",
    }
)
_NON_DATA_TYPES = frozenset({"submit", "button", "image", "reset"})
_AUTOINDEX_SORT_VALUE_RE = re.compile(r"^[A-Za-z](?:;[A-Za-z]=[A-Za-z])+$")
_SECURITY_LEVEL_VALUES = frozenset({"low", "medium", "high", "impossible"})
MAX_INPUT_NAME_CHARS = 160
_INPUT_NAME_POLLUTION_MARKERS = (
    "...[truncated]",
    "[truncated]",
    "\nhttp/",
    "\r\nhttp/",
    "http/1.1 ",
    "http/2 ",
)


def is_valid_input_name(value: object) -> bool:
    """Whether an observed control name is safe to persist as an input unit.

    Response previews and model repair text can leak into a malformed URL or a
    typed-state update.  A string such as
    ``"...[truncated]\\nHTTP/1.1 200 OK"`` is not a parameter and must never
    create a permanently unreviewable coverage obligation.
    """

    name = str(value or "").strip()
    if not name or len(name) > MAX_INPUT_NAME_CHARS:
        return False
    if any(ord(char) < 32 or ord(char) == 127 for char in name):
        return False
    if any(char.isspace() for char in name):
        return False
    lowered = name.casefold()
    return not any(marker in lowered for marker in _INPUT_NAME_POLLUTION_MARKERS)


def context_only_input_reason(row: Mapping[str, object]) -> str:
    """Return a structural reason when a unit is not a vulnerability sink.

    Unknown fields return an empty string and remain model-reviewable.  The
    allowlist is about HTML/control semantics, never a vulnerability class.
    """

    name = str(row.get("name") or "").strip().casefold()
    declared_type = str(row.get("declared_type") or "").strip().casefold()
    sample = str(row.get("sample") or "").strip()
    endpoint = str(row.get("endpoint") or "").strip()
    location = str(row.get("location") or "").strip().casefold()
    path = urlparse(endpoint).path.casefold()

    if location in {"header", "headers"} and name in _RESPONSE_HEADER_NAMES:
        return f"response_header_observation:{name}"
    if name in _CONTEXT_ONLY_NAMES:
        return f"control_field:{name}"
    if bool(row.get("is_token")):
        return "nonce_control"
    if declared_type in _NON_DATA_TYPES:
        return f"non_data_control:{declared_type}"
    if name == "c" and _AUTOINDEX_SORT_VALUE_RE.match(sample):
        return "directory_index_sort_control"
    if name == "security" and (
        sample.casefold() in _SECURITY_LEVEL_VALUES
        or (declared_type == "select" and path.endswith("/security.php"))
    ):
        return "session_security_preference"
    if name in {"doc", "page"} and path.endswith("/instructions.php"):
        return "documentation_selector"
    return ""


def is_context_only_input(row: Mapping[str, object]) -> bool:
    return bool(context_only_input_reason(row))
