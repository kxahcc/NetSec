"""Filesystem trust boundaries shared by tool planning and execution."""

from __future__ import annotations

from collections.abc import Mapping

COOKIE_JAR_ARGUMENT_KEYS = frozenset(
    {"load_cookie_jar_path", "cookie_jar_path", "cookie_jar_save_path", "cookie_jar"}
)


def is_agent_cookie_jar_path(path: str) -> bool:
    """Only Agent-owned artifacts/tmp files may be read as cookie jars."""

    normalized = str(path or "").strip().replace("\\", "/")
    return bool(
        normalized
        and (
            "artifacts/" in normalized
            or normalized.startswith("/tmp/")
            or normalized.startswith("tmp/")
        )
    )


def is_agent_owned_file_path(path: str) -> bool:
    """Only Agent-owned artifacts/tmp files may be read as tool input."""

    return is_agent_cookie_jar_path(path)


def invalid_cookie_jar_paths(value: object, *, depth: int = 0) -> list[str]:
    """Return nested cookie-jar paths that violate the Agent-owned boundary."""

    if depth > 8:
        return []
    if isinstance(value, Mapping):
        invalid: list[str] = []
        for key, nested in value.items():
            if str(key) in COOKIE_JAR_ARGUMENT_KEYS and str(nested or "").strip():
                path = str(nested).strip()
                if not is_agent_cookie_jar_path(path) and path not in invalid:
                    invalid.append(path)
            invalid.extend(invalid_cookie_jar_paths(nested, depth=depth + 1))
        return invalid
    if isinstance(value, (list, tuple)):
        invalid = []
        for nested in value:
            invalid.extend(invalid_cookie_jar_paths(nested, depth=depth + 1))
        return invalid
    return []
