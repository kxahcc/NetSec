"""Input-point coverage for a run (design review 03 §4.3).

``endpoint_coverage`` answers "did we request every endpoint we found".
That is not the same question as "did we ever supply a value to every input
point we found": an endpoint can be requested without its parameters ever being
exercised, which is how a whole vulnerability class disappears while the
endpoint count still looks complete.

This module is a pure function over stored records, so the report, the depth
panel and the agent context cannot disagree with the events:

* **discovered** -- ``(endpoint, param)`` pairs seen in observed URLs (crawl
  output, surface URLs, tool calls).  Form/JSON inputs join this same inventory
  once the surface model records them (Wave 3 next slice);
* **tested** -- a recorded request whose URL carried that parameter with a
  value;
* **untested** -- discovered minus tested, with an explicit reason so "we never
  tried" is never silent.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import parse_qsl, urlparse

INPUT_COVERAGE_SCHEMA_VERSION = "netsec.input_coverage/1"

MAX_LISTED = 60


def _iter_urls(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        if value.startswith(("http://", "https://")):
            yield value
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            yield from _iter_urls(item)
        return
    if isinstance(value, Mapping):
        for item in value.values():
            yield from _iter_urls(item)


def _endpoint_of(url: str) -> str:
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        return ""
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"


def _pairs(url: str) -> list[tuple[str, str]]:
    """(endpoint, param) pairs of one URL, with the observed value."""

    endpoint = _endpoint_of(url)
    if not endpoint:
        return []
    return [
        (endpoint, name)
        for name, _value in parse_qsl(urlparse(url).query, keep_blank_values=True)
        if name
    ]


def build_input_coverage(
    events: Sequence[Any],
    *,
    extra_urls: Iterable[str] = (),
) -> dict[str, Any]:
    """Input-point coverage from recorded requests.

    ``events`` may be event objects or stored event mappings; anything without a
    recognisable ``event_type``/``payload`` pair is ignored rather than guessed
    at.
    """

    discovered: dict[tuple[str, str], str] = {}
    tested: dict[tuple[str, str], str] = {}
    for event in events:
        event_type = str(
            getattr(event, "event_type", None)
            or (event.get("event_type") if isinstance(event, Mapping) else "")
            or ""
        )
        payload = (
            getattr(event, "payload", None)
            if not isinstance(event, Mapping)
            else event.get("payload")
        )
        if not isinstance(payload, Mapping):
            continue
        body = payload.get("payload") if isinstance(payload.get("payload"), Mapping) else payload
        is_request = event_type in {
            "agent_runtime.tool_call_completed",
            "external_mcp.tool_call_completed",
            "web_surface.assessed",
            "agent_runtime.capability_probe_executed",
        }
        for url in _iter_urls(body):
            for endpoint, param in _pairs(url):
                discovered.setdefault((endpoint, param), url)
                if is_request:
                    tested[(endpoint, param)] = url
    for url in extra_urls:
        for endpoint, param in _pairs(str(url)):
            discovered.setdefault((endpoint, param), str(url))

    untested = sorted(
        (endpoint, param, discovered[(endpoint, param)])
        for (endpoint, param) in discovered.keys() - tested.keys()
    )
    rows = [
        {"endpoint": endpoint, "param": param, "observed_url": url}
        for endpoint, param, url in untested[:MAX_LISTED]
    ]
    return {
        "schema_version": INPUT_COVERAGE_SCHEMA_VERSION,
        "discovered_count": len(discovered),
        "tested_count": len(discovered.keys() & tested.keys()),
        "untested_count": len(untested),
        "untested": rows,
        "untested_truncated": max(0, len(untested) - len(rows)),
        "untested_reason": "not_attempted",
    }
