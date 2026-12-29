"""Core-safe text and URL normalization helpers."""

from __future__ import annotations

import ast
import re
from typing import Any
from urllib.parse import unquote_plus, urlsplit, urlunsplit


_SENSITIVE_QUERY_KEY_FRAGMENTS = (
    "apikey",
    "accesskey",
    "privatekey",
    "secretkey",
    "authorization",
    "password",
    "passwd",
    "credential",
    "sessionid",
    "cookie",
    "secret",
    "token",
)
_SENSITIVE_QUERY_EXACT_KEYS = frozenset(
    {"auth", "key", "sig", "signature", "session", "sid"}
)
_ANSI_ESCAPE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_LONG_ENCODED_RUN = re.compile(
    r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{180,}={0,2}(?![A-Za-z0-9+/=])"
)
_BYTES_LITERAL = re.compile(r"^b(['\"])(.*)\1$", re.DOTALL)
_ESCAPED_BYTE = re.compile(r"\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|n|r|t|\\|'|\")")
_HEX_ESCAPE = re.compile(r"\\x([0-9a-fA-F]{2})")
_LISTING_TOTAL = re.compile(r"^total\s+\d+$")
_LISTING_PERMISSIONS = re.compile(r"^[bcdlps-][rwxStTs-]{9}[+@.]?\s+\d+\s+")


def bounded_text(value: Any, limit: int = 512) -> str:
    return str(value or "").strip()[:limit]


def _decode_escape_sequence(match: re.Match[str]) -> str:
    token = match.group(1)
    if token == "n":
        return "\n"
    if token == "r":
        return "\r"
    if token == "t":
        return "\t"
    if token in {"\\", "'", '"'}:
        return token
    if token.startswith("x"):
        return bytes([int(token[2:], 16)]).decode("latin-1")
    return chr(int(token[2:], 16))


def _unwrap_byte_literal(text: str) -> str:
    stripped = text.strip()
    if not stripped.lower().startswith(("b'", 'b"')):
        return text
    if len(stripped) <= 65_536:
        try:
            value = ast.literal_eval(stripped)
        except (SyntaxError, ValueError, MemoryError):
            value = None
        if isinstance(value, bytes):
            decoded = value.decode("utf-8", errors="replace")
            if "\ufffd" in decoded or any(
                ord(character) < 32 and character not in "\n\r\t"
                for character in decoded
            ):
                return "[binary data omitted]"
            return decoded
    match = _BYTES_LITERAL.fullmatch(stripped)
    if match is None:
        return text
    return _ESCAPED_BYTE.sub(_decode_escape_sequence, match.group(2))


def _decode_inline_bytes_body(body: str) -> str:
    if any(
        int(token.group(1), 16) < 32 or int(token.group(1), 16) >= 127
        for token in _HEX_ESCAPE.finditer(body)
    ):
        return "[binary data omitted]"
    decoded = _ESCAPED_BYTE.sub(_decode_escape_sequence, body)
    if any(
        ord(character) < 32 and character not in "\n\r\t"
        for character in decoded
    ):
        return "[binary data omitted]"
    return decoded


def _replace_inline_byte_literals(text: str) -> str:
    output: list[str] = []
    cursor = 0
    length = len(text)
    while cursor < length:
        character = text[cursor]
        previous = text[cursor - 1] if cursor else ""
        if (
            character == "b"
            and cursor + 1 < length
            and text[cursor + 1] in {"'", '"'}
            and not (previous.isascii() and (previous.isalnum() or previous == "_"))
        ):
            quote = text[cursor + 1]
            index = cursor + 2
            body: list[str] = []
            closed = False
            while index < length:
                item = text[index]
                if item == "\n":
                    break
                if item == "\\":
                    if index + 1 < length:
                        body.append(item)
                        body.append(text[index + 1])
                        index += 2
                        continue
                    index += 1
                    break
                if item == quote:
                    closed = True
                    index += 1
                    break
                body.append(item)
                index += 1
            if closed:
                output.append(_decode_inline_bytes_body("".join(body)))
                cursor = index
                continue
            if body:
                output.append("[binary data omitted]")
                cursor = index
                continue
        output.append(character)
        cursor += 1
    return "".join(output)


def normalize_technical_text(value: Any) -> str:
    """Normalize raw technical text while preserving Markdown line structure."""

    raw = str(value or "").replace("\r\n", "\n").replace("\r", "\n")
    raw = _ANSI_ESCAPE.sub("", raw)
    raw = _replace_inline_byte_literals(raw)
    return "".join(
        character
        for character in raw
        if character in {"\n", "\t"} or ord(character) >= 32
    )


def readable_excerpt(
    value: Any,
    limit: int = 320,
    *,
    max_lines: int = 3,
) -> str:
    """Return a bounded human summary without exposing raw byte/encoding dumps.

    The raw value remains unchanged in the source observation or artifact. This
    helper is only for model-facing summaries and operator cards/reports.
    """

    ceiling = max(32, int(limit))
    raw = _unwrap_byte_literal(str(value or ""))
    raw = _replace_inline_byte_literals(raw)
    raw = raw.replace("\r\n", "\n").replace("\r", "\n")
    raw = _ANSI_ESCAPE.sub("", raw)
    raw = _LONG_ENCODED_RUN.sub("[encoded data omitted]", raw)
    raw = "".join(
        character
        for character in raw
        if character in {"\n", "\t"} or ord(character) >= 32
    )
    lines = [
        re.sub(r"[ \t]+", " ", line).strip()
        for line in raw.splitlines()
    ]
    nonempty = [line for line in lines if line]
    if not nonempty:
        return ""
    listing_lines = nonempty
    collapsed_listing = (
        len(nonempty) == 1
        and " · " in nonempty[0]
        and _LISTING_TOTAL.fullmatch(nonempty[0].split(" · ", 1)[0].strip())
    )
    if collapsed_listing:
        listing_lines = [
            part.strip()
            for part in nonempty[0].split(" · ")
            if part.strip()
        ]
    if listing_lines and _LISTING_TOTAL.fullmatch(listing_lines[0]):
        entries: list[str] = []
        for line in listing_lines[1:]:
            if not _LISTING_PERMISSIONS.match(line):
                continue
            parts = line.split(maxsplit=8)
            if len(parts) == 9:
                name = parts[8].split(" -> ", 1)[0].strip()
                if name:
                    entries.append(name)
        if entries:
            meaningful = [name for name in entries if name not in {".", ".."}]
            if not meaningful:
                return "directory listing"
            visible = ", ".join(meaningful[:4])
            remaining = len(meaningful) - min(len(meaningful), 4)
            suffix = f" (+{remaining} more)" if remaining > 0 else ""
            listing = f"directory listing: {visible}{suffix}"
            return listing[:ceiling]
    if len(nonempty) == 1 and len(nonempty[0]) <= ceiling:
        return nonempty[0]
    selected: list[str] = []
    used = 0
    for line in nonempty[: max(1, int(max_lines))]:
        remaining = ceiling - used
        if remaining <= 0:
            break
        piece = line
        if len(piece) > min(180, remaining):
            piece = piece[: max(1, min(180, remaining) - 1)].rstrip() + "…"
        if not piece:
            continue
        separator = " · " if selected else ""
        if len(separator) + len(piece) > remaining:
            piece = piece[: max(1, remaining - len(separator) - 1)].rstrip() + "…"
        selected.append(piece)
        used += len(separator) + len(piece)
    result = " · ".join(selected)
    hidden_lines = len(nonempty) - len(selected)
    if hidden_lines > 0 and len(result) + 14 < ceiling:
        result += f" · +{hidden_lines} lines"
    if len(result) > ceiling:
        result = result[: ceiling - 1].rstrip() + "…"
    return result


def _is_sensitive_query_key(name: str) -> bool:
    decoded = unquote_plus(str(name or "")).strip()
    normalized = re.sub(r"[^a-z0-9]+", "", decoded.casefold())
    return normalized in _SENSITIVE_QUERY_EXACT_KEYS or any(
        fragment in normalized for fragment in _SENSITIVE_QUERY_KEY_FRAGMENTS
    )


def _redact_query(query: str) -> str:
    if not query:
        return ""
    parts: list[str] = []
    for part in query.split("&"):
        name, separator, _value = part.partition("=")
        if separator and _is_sensitive_query_key(name):
            parts.append(f"{name}=[REDACTED]")
        else:
            parts.append(part)
    return "&".join(parts)


def safe_url(
    value: Any,
    limit: int = 2048,
    *,
    preserve_query: bool = False,
) -> str:
    raw = bounded_text(value, limit)
    if not raw:
        return ""
    if "://" in raw:
        try:
            parsed = urlsplit(raw)
            host = parsed.hostname or ""
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            port = f":{parsed.port}" if parsed.port else ""
            query = _redact_query(parsed.query) if preserve_query else ""
            return urlunsplit(
                (parsed.scheme, f"{host}{port}", parsed.path, query, "")
            )[:limit]
        except ValueError:
            return "[redacted-url]"
    if "@" in raw:
        prefix, _, host = raw.rpartition("@")
        if ":" in prefix and prefix.casefold() != "git":
            return f"[redacted]@{host}"[:512]
    return raw[:512]


__all__ = [
    "bounded_text",
    "normalize_technical_text",
    "readable_excerpt",
    "safe_url",
]
