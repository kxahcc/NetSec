"""Input points of an observed surface.

Stage 1 used to model a target as a list of URLs, which is why hypotheses had
to be guessed from field mappings and path names: nothing in the model said
*where a value can be supplied*.  This module derives that layer from facts the
run already observed:

* query parameters of an observed URL (``location="query"``);
* form fields of an observed HTML document (``location="body_form"``), with
  upload controls recognised as ``location="upload"``;
* token/hidden fields flagged as ``is_token`` so CSRF/state-change hypotheses
  have a structural basis instead of a name guess.

Everything is a pure function over text the crawler already fetched, and every
input carries the ``source_ref`` of the observation it came from, so a reader
can always answer "where did this input point come from".  No target-specific
vocabulary is used; the token heuristic looks for the *shape* of a
token field (hidden + a name that reads like a nonce) and is only a hint.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urljoin, urlparse

from netsec_v2_contracts.input_semantics import is_valid_input_name

QUERY = "query"
BODY_FORM = "body_form"
BODY_JSON = "body_json"
UPLOAD = "upload"
COOKIE = "cookie"
PATH_PARAM = "path"

#: Bounds for the JSON walker: a document is a surface map, not a data store.
MAX_JSON_KEYS = 120
MAX_JSON_DEPTH = 4

_TOKEN_NAME_HINTS = ("csrf", "xsrf", "token", "nonce", "authenticity", "_token", "anticsrf")
_UPLOAD_TYPES = {"file"}
_SUBMIT_TYPES = {"submit", "button", "image", "reset"}

#: A real target can serve a multi-megabyte page, and the crawler fetches many
#: pages per asset.  Parsing an unbounded document would spend memory and time
#: on markup that cannot contain more forms than this bound allows; the
#: inventory is a surface map, not a full document archive.
MAX_HTML_PARSE_CHARS = 1_500_000
@dataclass(frozen=True)
class SurfaceInput:
    """One place a value can be supplied, derived from an observed fact."""

    endpoint: str
    method: str
    location: str
    name: str
    declared_type: str = ""
    required: bool = False
    is_token: bool = False
    sample: str = ""
    source_ref: str = ""

    @property
    def unit_key(self) -> tuple[str, str, str, str]:
        """The identity of a coverage unit row: endpoint + method + location + name."""

        return (self.endpoint, self.method.upper(), self.location, self.name)


class _FormParser(HTMLParser):
    """Collect forms, their fields and their submit controls."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict[str, object]] = []
        self._current: dict[str, object] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = {key.lower(): (value or "") for key, value in attrs}
        if tag == "form":
            self._current = {
                "action": attributes.get("action", ""),
                "method": (attributes.get("method") or "get").upper(),
                "fields": [],
            }
            self.forms.append(self._current)
            return
        if tag in {"input", "button", "textarea", "select"} and self._current is not None:
            fields = self._current["fields"]
            assert isinstance(fields, list)
            fields.append(
                {
                    "name": attributes.get("name", ""),
                    "type": (
                        attributes.get("type", "submit" if tag == "button" else "text").lower()
                        if tag in {"input", "button"}
                        else ("textarea" if tag == "textarea" else "select")
                    ),
                    "required": "required" in attributes,
                    "value": attributes.get("value", ""),
                }
            )

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._current = None


def _is_token_field(field_type: str, name: str) -> bool:
    lowered = name.lower()
    if field_type == "hidden" and any(hint in lowered for hint in _TOKEN_NAME_HINTS):
        return True
    return any(hint in lowered for hint in _TOKEN_NAME_HINTS)


def inputs_from_url(url: str, *, source_ref: str = "") -> tuple[SurfaceInput, ...]:
    """Query parameters of one observed URL."""

    text = str(url or "").strip()
    if not text:
        return ()
    # Every input point must name where it came from.  When the
    # caller does not name a source, the URL it was parsed out of *is* the
    # source: an untraceable row is exactly what makes a coverage reading
    # unauditable.
    source_ref = str(source_ref or text)
    try:
        parsed = urlparse(text)
    except ValueError:
        return ()
    if not parsed.query:
        return ()
    endpoint = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
    found: list[SurfaceInput] = []
    for name, value in parse_qsl(parsed.query, keep_blank_values=True):
        if not is_valid_input_name(name):
            continue
        found.append(
            SurfaceInput(
                endpoint=endpoint,
                method="GET",
                location=QUERY,
                name=name,
                sample=str(value)[:80],
                source_ref=source_ref,
            )
        )
    return tuple(found)


def inputs_from_html(
    html: str,
    *,
    endpoint: str,
    source_ref: str = "",
) -> tuple[SurfaceInput, ...]:
    """Form fields of one observed document, resolved against its endpoint."""

    text = str(html or "")
    truncated = False
    if len(text) > MAX_HTML_PARSE_CHARS:
        text = text[:MAX_HTML_PARSE_CHARS]
        truncated = True
    if "<form" not in text.lower():
        return ()
    parser = _FormParser()
    try:
        parser.feed(text)
    except Exception:  # noqa: BLE001 - malformed HTML must not fail a run
        return ()
    found: list[SurfaceInput] = []
    for form in parser.forms:
        action = str(form.get("action") or "").strip()
        method = str(form.get("method") or "GET").upper()
        target = urljoin(endpoint, action) if action else endpoint
        parsed = urlparse(target)
        form_endpoint = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
        fields = form.get("fields") or []
        submit_names: list[str] = []
        has_data_field = any(
            isinstance(field, dict)
            and str(field.get("type") or "text").lower() not in _SUBMIT_TYPES
            and is_valid_input_name(str(field.get("name") or "").strip())
            and not (
                str(field.get("type") or "text").lower() == "hidden"
                and _is_token_field("hidden", str(field.get("name") or ""))
            )
            for field in fields
        )
        for field in fields:
            if not isinstance(field, dict):
                continue
            field_type = str(field.get("type") or "text")
            name = str(field.get("name") or "").strip()
            if field_type in _SUBMIT_TYPES:
                if name:
                    submit_names.append(name)
                continue
            if not is_valid_input_name(name):
                continue
            location = (
                UPLOAD
                if field_type in _UPLOAD_TYPES
                else QUERY
                if method == "GET"
                else BODY_FORM
            )
            found.append(
                SurfaceInput(
                    endpoint=form_endpoint,
                    method=method,
                    location=location,
                    name=name,
                    declared_type=field_type,
                    required=bool(field.get("required")),
                    is_token=_is_token_field(field_type, name),
                    sample=str(field.get("value") or "")[:80],
                    source_ref=source_ref,
                )
            )
        # A submit control is itself part of the surface: it is what makes the
        # form an *operation* candidate rather than a page fragment. A form with
        # no data fields (or only hidden tokens) is represented as an operation
        # rather than a generic submit button. This keeps normal form buttons out
        # of coverage debt while preserving action-only pages that generate
        # sessions, rotate tokens or perform other stateful operations.
        for name in submit_names:
            if not is_valid_input_name(name):
                continue
            found.append(
                SurfaceInput(
                    endpoint=form_endpoint,
                    method=method,
                    location=QUERY if method == "GET" else BODY_FORM,
                    name=name,
                    declared_type="submit" if has_data_field else "operation",
                    source_ref=source_ref,
                )
            )
    if truncated:
        # Say so instead of silently mapping a partial page: the caller can
        # fetch the rest or record it as a missing input point.
        found.append(
            SurfaceInput(
                endpoint=str(endpoint or ""),
                method="GET",
                location=BODY_FORM,
                name="__truncated_document__",
                declared_type="truncation_marker",
                sample=str(MAX_HTML_PARSE_CHARS),
                source_ref=source_ref,
            )
        )
    return tuple(found)


def inputs_from_form_snapshot(
    forms: Iterable[Mapping[str, object]],
    *,
    endpoint: str,
    source_ref: str = "",
) -> tuple[SurfaceInput, ...]:
    """Form fields captured from a live browser DOM.

    HTML parsing only sees the initial response. Browser snapshots include forms
    inserted or enabled by JavaScript, so they are normalized through the same
    input-unit identity and token/upload semantics as static forms.
    """

    found: list[SurfaceInput] = []
    for form in forms:
        if not isinstance(form, Mapping):
            continue
        action = str(form.get("action") or "").strip()
        method = str(form.get("method") or "GET").strip().upper()
        target = urljoin(endpoint, action) if action else endpoint
        parsed = urlparse(target)
        form_endpoint = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
        for field in form.get("fields") or ():
            if not isinstance(field, Mapping):
                continue
            field_type = str(field.get("type") or "text").strip().lower()
            name = str(field.get("name") or "").strip()
            if field_type in _SUBMIT_TYPES or not is_valid_input_name(name):
                continue
            location = UPLOAD if field_type in _UPLOAD_TYPES else QUERY if method == "GET" else BODY_FORM
            found.append(
                SurfaceInput(
                    endpoint=form_endpoint,
                    method=method,
                    location=location,
                    name=name,
                    declared_type=field_type,
                    required=bool(field.get("required")),
                    is_token=_is_token_field(field_type, name),
                    sample=str(field.get("value") or "")[:80],
                    source_ref=source_ref,
                )
            )
    return tuple(found)


def inputs_from_json_body(
    body: str,
    *,
    endpoint: str,
    method: str = "POST",
    source_ref: str = "",
) -> tuple[SurfaceInput, ...]:
    """Field names of an observed JSON request/response body.

    Nested objects are flattened with dots (``user.email``) so a nested field is
    still an addressable input point; depth and key count are bounded because
    this is a surface map, not a data store.
    """

    text = str(body or "").strip()
    if not text or text[0] not in "[{":
        return ()
    try:
        parsed = json.loads(text)
    except (ValueError, TypeError):
        return ()

    found: list[SurfaceInput] = []

    def walk(value: object, prefix: str, depth: int) -> None:
        if len(found) >= MAX_JSON_KEYS or depth > MAX_JSON_DEPTH:
            return
        if isinstance(value, dict):
            for key, child in value.items():
                name = f"{prefix}.{key}" if prefix else str(key)
                if isinstance(child, (dict, list)):
                    walk(child, name, depth + 1)
                    continue
                if not is_valid_input_name(name):
                    continue
                found.append(
                    SurfaceInput(
                        endpoint=str(endpoint or ""),
                        method=str(method or "POST").upper(),
                        location=BODY_JSON,
                        name=name,
                        declared_type=type(child).__name__,
                        source_ref=source_ref,
                    )
                )
                if len(found) >= MAX_JSON_KEYS:
                    return
        elif isinstance(value, list) and value:
            # A list is represented once: the array itself is the input point.
            found.append(
                SurfaceInput(
                    endpoint=str(endpoint or ""),
                    method=str(method or "POST").upper(),
                    location=BODY_JSON,
                    name=f"{prefix}[]" if prefix else "[]",
                    declared_type="list",
                    source_ref=source_ref,
                )
            )

    walk(parsed, "", 0)
    return tuple(found)


_SET_COOKIE_RE = re.compile(r"^\s*set-cookie:\s*([^=;\s]+)=", re.IGNORECASE | re.MULTILINE)


def inputs_from_cookies(
    raw_response: str,
    *,
    endpoint: str,
    source_ref: str = "",
) -> tuple[SurfaceInput, ...]:
    """Cookie names a response asks the client to send back.

    A cookie is an input point we control (`location="cookie"`), which is what
    makes session/identity hypotheses (and their evidence shapes) addressable.
    """

    text = str(raw_response or "")
    names = _SET_COOKIE_RE.findall(text)
    found: list[SurfaceInput] = []
    for name in dict.fromkeys(names):
        if not is_valid_input_name(name):
            continue
        found.append(
            SurfaceInput(
                endpoint=str(endpoint or ""),
                method="GET",
                location=COOKIE,
                name=str(name),
                declared_type="cookie",
                is_token=False,
                source_ref=source_ref,
            )
        )
    return tuple(found)


_OBJECT_ID_RE = re.compile(r"^(\d{1,12}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$", re.IGNORECASE)


def inputs_from_path(url: str, *, source_ref: str = "") -> tuple[SurfaceInput, ...]:
    """Path segments that look like object identifiers.

    These are the inputs horizontal-access hypotheses are about ("can I read
    someone else's object by changing this number"), so they belong in the same
    inventory rather than being inferred later from a URL string.
    """

    parsed = urlparse(str(url or ""))
    if not parsed.scheme or not parsed.netloc:
        return ()
    # Same rule as the query-parameter path: an unnamed source defaults to the
    # observation this row was derived from.
    source_ref = str(source_ref or url)
    endpoint = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
    found: list[SurfaceInput] = []
    for segment in [part for part in parsed.path.split("/") if part]:
        if not _OBJECT_ID_RE.match(segment):
            continue
        found.append(
            SurfaceInput(
                endpoint=endpoint,
                method="GET",
                location=PATH_PARAM,
                name="path_id",
                declared_type="object_id",
                sample=segment,
                source_ref=source_ref,
            )
        )
    return tuple(found)


def build_input_inventory(
    *,
    urls: Iterable[str] = (),
    documents: Sequence[tuple[str, str]] = (),
    json_documents: Sequence[tuple[str, str, str]] = (),
    raw_responses: Sequence[tuple[str, str]] = (),
    form_snapshots: Sequence[tuple[str, Sequence[Mapping[str, object]]]] = (),
    source_ref: str = "",
) -> tuple[SurfaceInput, ...]:
    """Merge URL and document inputs into one de-duplicated inventory.

    ``documents`` is a sequence of ``(endpoint, html)`` pairs.  Identity is
    ``SurfaceInput.unit_key`` so the same field discovered twice (crawl + form)
    counts once.
    """

    collected: list[SurfaceInput] = []
    for url in urls:
        collected.extend(inputs_from_url(str(url), source_ref=source_ref))
    for endpoint, html in documents:
        collected.extend(
            inputs_from_html(str(html), endpoint=str(endpoint), source_ref=source_ref)
        )
    for endpoint, method, body in json_documents:
        collected.extend(
            inputs_from_json_body(
                str(body),
                endpoint=str(endpoint),
                method=str(method),
                source_ref=source_ref,
            )
        )
    for endpoint, raw in raw_responses:
        collected.extend(
            inputs_from_cookies(str(raw), endpoint=str(endpoint), source_ref=source_ref)
        )
    for endpoint, forms in form_snapshots:
        collected.extend(
            inputs_from_form_snapshot(
                forms,
                endpoint=str(endpoint),
                source_ref=source_ref,
            )
        )
    for url in urls:
        collected.extend(inputs_from_path(str(url), source_ref=source_ref))
    seen: set[tuple[str, str, str, str]] = set()
    unique: list[SurfaceInput] = []
    for item in collected:
        if item.unit_key in seen:
            continue
        seen.add(item.unit_key)
        unique.append(item)
    return tuple(unique)
