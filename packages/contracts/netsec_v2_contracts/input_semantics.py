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
_NON_DATA_TYPES = frozenset({"submit", "button", "image", "reset"})
_AUTOINDEX_SORT_VALUE_RE = re.compile(r"^[A-Za-z](?:;[A-Za-z]=[A-Za-z])+$")
_SECURITY_LEVEL_VALUES = frozenset({"low", "medium", "high", "impossible"})


def context_only_input_reason(row: Mapping[str, object]) -> str:
    """Return a structural reason when a unit is not a vulnerability sink.

    Unknown fields return an empty string and remain model-reviewable.  The
    allowlist is about HTML/control semantics, never a vulnerability class.
    """

    name = str(row.get("name") or "").strip().casefold()
    declared_type = str(row.get("declared_type") or "").strip().casefold()
    sample = str(row.get("sample") or "").strip()
    endpoint = str(row.get("endpoint") or "").strip()
    path = urlparse(endpoint).path.casefold()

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
