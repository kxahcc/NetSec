"""Input points of an observed surface (design review 03 §4.2).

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

from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Iterable, Sequence
from urllib.parse import parse_qsl, urljoin, urlparse

QUERY = "query"
BODY_FORM = "body_form"
UPLOAD = "upload"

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
        if tag in {"input", "textarea", "select"} and self._current is not None:
            fields = self._current["fields"]
            assert isinstance(fields, list)
            fields.append(
                {
                    "name": attributes.get("name", ""),
                    "type": (
                        attributes.get("type", "text").lower()
                        if tag == "input"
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
    try:
        parsed = urlparse(text)
    except ValueError:
        return ()
    if not parsed.query:
        return ()
    endpoint = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
    found: list[SurfaceInput] = []
    for name, value in parse_qsl(parsed.query, keep_blank_values=True):
        if not name:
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
        for field in fields:
            if not isinstance(field, dict):
                continue
            field_type = str(field.get("type") or "text")
            name = str(field.get("name") or "").strip()
            if field_type in _SUBMIT_TYPES:
                if name:
                    submit_names.append(name)
                continue
            if not name:
                continue
            location = UPLOAD if field_type in _UPLOAD_TYPES else BODY_FORM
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
        # form an *operation* candidate rather than a page fragment.
        for name in submit_names:
            found.append(
                SurfaceInput(
                    endpoint=form_endpoint,
                    method=method,
                    location=BODY_FORM,
                    name=name,
                    declared_type="submit",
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


def build_input_inventory(
    *,
    urls: Iterable[str] = (),
    documents: Sequence[tuple[str, str]] = (),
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
    seen: set[tuple[str, str, str, str]] = set()
    unique: list[SurfaceInput] = []
    for item in collected:
        if item.unit_key in seen:
            continue
        seen.add(item.unit_key)
        unique.append(item)
    return tuple(unique)
