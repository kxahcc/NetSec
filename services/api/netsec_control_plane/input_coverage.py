"""Input-point coverage for a run.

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
        # Tool summaries and previews often begin with the target URL and then
        # continue with prose ("http://host [302] Apache ...").  They are not
        # URL values, and handing them to the URL parser made the whole report
        # fail on ``ValueError: Invalid IPv6 URL``.
        if value.startswith(("http://", "https://")) and not any(char.isspace() for char in value):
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
    try:
        parsed = urlparse(url)
    except ValueError:
        return ""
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
    extra_inputs: Iterable[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Input-point coverage from recorded requests.

    ``events`` may be event objects or stored event mappings; anything without a
    recognisable ``event_type``/``payload`` pair is ignored rather than guessed
    at.

    ``extra_inputs`` accepts input points the surface model derived from
    documents (``{"endpoint", "method", "location", "name"}``), so a form field
    is part of the same inventory as a query parameter instead of living in a
    parallel count.
    """

    discovered: dict[tuple[str, str, str, str], str] = {}
    tested: dict[tuple[str, str, str, str], str] = {}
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
                key = (endpoint, "GET", "query", param)
                discovered.setdefault(key, url)
                if is_request:
                    tested[key] = url
        # Structured input points recorded by the surface model (form fields,
        # uploads, token fields) join the same inventory as query parameters
        # instead of living in a parallel count (design review 03 §4.2/4.3).
        for item in body.get("input_points") or ():
            if not isinstance(item, Mapping):
                continue
            endpoint = str(item.get("endpoint") or "")
            name = str(item.get("name") or "")
            if not endpoint or not name:
                continue
            key = (
                endpoint,
                str(item.get("method") or "GET").upper(),
                str(item.get("location") or "query"),
                name,
            )
            discovered.setdefault(key, str(item.get("source_ref") or endpoint))
        # Host target sessions carry their model-authored hypotheses in the
        # durable session events. A hypothesis with evidence was executed even
        # when the command itself was a shell wrapper whose URL is not parseable
        # by `_iter_urls`.
        holder = [body]
        metadata = body.get("metadata")
        if isinstance(metadata, Mapping):
            holder.append(metadata)
        for container in holder:
            for hypothesis in (
                container.get("hypotheses")
                or container.get("hypothesis_updates")
                or ()
            ):
                if not isinstance(hypothesis, Mapping):
                    continue
                endpoint = _endpoint_of(
                    str(hypothesis.get("target") or "")
                )
                parameter = str(hypothesis.get("parameter") or "").strip()
                if (
                    endpoint
                    and parameter
                    and (
                        hypothesis.get("evidence_refs")
                        or hypothesis.get("evidence_ref")
                    )
                ):
                    for candidate in tuple(discovered):
                        if candidate[0] == endpoint and candidate[3] == parameter:
                            tested[candidate] = discovered[candidate]
    for url in extra_urls:
        for endpoint, param in _pairs(str(url)):
            discovered.setdefault((endpoint, "GET", "query", param), str(url))
    for item in extra_inputs:
        endpoint = str(item.get("endpoint") or "")
        name = str(item.get("name") or "")
        if not endpoint or not name:
            continue
        key = (
            endpoint,
            str(item.get("method") or "GET").upper(),
            str(item.get("location") or "query"),
            name,
        )
        discovered.setdefault(key, str(item.get("source_ref") or ""))
        if key in tested:
            continue
        # A form/JSON field is only "tested" when a recorded request actually
        # carried it; presence of the field name alone is not a value.
        for candidate, url in tuple(tested.items()):
            if candidate[0] == endpoint and candidate[3] == name:
                tested[key] = url

    untested = sorted(
        (
            endpoint,
            method,
            location,
            param,
            discovered[(endpoint, method, location, param)],
        )
        for (endpoint, method, location, param) in discovered.keys() - tested.keys()
    )
    rows = [
        {
            "endpoint": endpoint,
            "method": method,
            "location": location,
            "param": param,
            "observed_url": url,
        }
        for endpoint, method, location, param, url in untested[:MAX_LISTED]
    ]
    # The full discovered inventory (bounded), so a caller can turn "we saw this
    # input point" into work with a state instead of only reading counts.
    discovered_rows = [
        {
            "endpoint": endpoint,
            "method": method,
            "location": location,
            "param": param,
            "observed_url": url,
        }
        for (endpoint, method, location, param), url in sorted(discovered.items())[:MAX_LISTED]
    ]
    return {
        "schema_version": INPUT_COVERAGE_SCHEMA_VERSION,
        "discovered_count": len(discovered),
        "tested_count": len(discovered.keys() & tested.keys()),
        "untested_count": len(untested),
        "discovered": discovered_rows,
        "discovered_truncated": max(0, len(discovered) - MAX_LISTED),
        "untested": rows,
        "untested_truncated": max(0, len(untested) - len(rows)),
    }
