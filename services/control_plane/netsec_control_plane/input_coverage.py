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

from netsec_v2_contracts.input_semantics import (
    context_only_input_reason,
    is_valid_input_name,
)

INPUT_COVERAGE_SCHEMA_VERSION = "netsec.input_coverage/1"

MAX_LISTED = 60
_PASSIVE_INPUT_NAMES = {
    "login",
    "seccode",
    "seclev_submit",
    "submit",
}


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


def _pairs(url: str) -> list[tuple[str, str, str]]:
    """(endpoint, param, observed value) triples of one URL."""

    endpoint = _endpoint_of(url)
    if not endpoint:
        return []
    return [
        (endpoint, name, value)
        for name, value in parse_qsl(urlparse(url).query, keep_blank_values=True)
        if is_valid_input_name(name) and name.casefold() not in _PASSIVE_INPUT_NAMES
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
    tested_evidence: dict[tuple[str, str, str, str], tuple[str, ...]] = {}
    context_only: dict[tuple[str, str, str, str], dict[str, str]] = {}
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
            for endpoint, param, sample in _pairs(url):
                key = (endpoint, "GET", "query", param)
                reason = context_only_input_reason(
                    {"endpoint": endpoint, "location": "query", "name": param, "sample": sample}
                )
                if reason:
                    context_only[key] = {
                        "endpoint": endpoint,
                        "method": "GET",
                        "location": "query",
                        "param": param,
                        "basis": reason,
                    }
                    continue
                discovered.setdefault(key, url)
                if is_request:
                    tested[key] = url
                    tested_evidence[key] = tuple(
                        str(value)
                        for value in (
                            getattr(event, "evidence_refs", ())
                            if not isinstance(event, Mapping)
                            else event.get("evidence_refs")
                        )
                        or ()
                        if str(value)
                    )
        if event_type == "host.tool_batch.completed":
            for result in body.get("recent_results") or ():
                if not isinstance(result, Mapping):
                    continue
                if str(result.get("status") or "").strip().lower() not in {
                    "success",
                    "succeeded",
                    "completed",
                    "ok",
                    "partial",
                }:
                    continue
                for url in _iter_urls(result.get("request_arguments") or {}):
                    for endpoint, param, sample in _pairs(url):
                        key = (endpoint, "GET", "query", param)
                        reason = context_only_input_reason(
                            {
                                "endpoint": endpoint,
                                "location": "query",
                                "name": param,
                                "sample": sample,
                            }
                        )
                        if reason:
                            context_only[key] = {
                                "endpoint": endpoint,
                                "method": "GET",
                                "location": "query",
                                "param": param,
                                "basis": reason,
                            }
                            continue
                        discovered.setdefault(key, url)
                        tested[key] = url
                        tested_evidence[key] = tuple(
                            str(value)
                            for value in result.get("evidence_refs") or ()
                            if str(value)
                        )
        # Structured input points recorded by the surface model (form fields,
        # uploads, token fields) join the same inventory as query parameters
        # instead of living in a parallel count (design review 03 §4.2/4.3).
        for item in body.get("input_points") or ():
            if not isinstance(item, Mapping):
                continue
            endpoint = str(item.get("endpoint") or "")
            name = str(item.get("name") or "")
            if not endpoint or not is_valid_input_name(name):
                continue
            if name.casefold() in _PASSIVE_INPUT_NAMES:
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
                            tested_evidence[candidate] = tuple(
                                str(value)
                                for value in (
                                    hypothesis.get("evidence_refs")
                                    or hypothesis.get("evidence_ref")
                                    or ()
                                )
                                if str(value)
                            )
            # Authentication tools exercise the whole form on their target.  This
            # is recorded as a successful capability result, not as an arbitrary
            # URL containing the password.
            if event_type == "host.tool_batch.completed":
                for result in container.get("recent_results") or ():
                    if not isinstance(result, Mapping):
                        continue
                    if (
                        str(result.get("tool_id") or "") != "web_login_form"
                        or str(result.get("status") or "") != "success"
                    ):
                        continue
                    arguments = (
                        result.get("request_arguments")
                        if isinstance(result.get("request_arguments"), Mapping)
                        else {}
                    )
                    endpoint = _endpoint_of(
                        str(arguments.get("target") or arguments.get("url") or "")
                    )
                    if not endpoint:
                        continue
                    evidence_refs = tuple(
                        str(value)
                        for value in result.get("evidence_refs") or ()
                        if str(value)
                    )
                    for candidate in tuple(discovered):
                        if candidate[0] == endpoint and candidate[1] == "POST":
                            tested[candidate] = discovered[candidate]
                            tested_evidence[candidate] = evidence_refs
    for url in extra_urls:
        for endpoint, param, sample in _pairs(str(url)):
            key = (endpoint, "GET", "query", param)
            reason = context_only_input_reason(
                {"endpoint": endpoint, "location": "query", "name": param, "sample": sample}
            )
            if reason:
                context_only[key] = {
                    "endpoint": endpoint,
                    "method": "GET",
                    "location": "query",
                    "param": param,
                    "basis": reason,
                }
                continue
            discovered.setdefault(key, str(url))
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
        reason = context_only_input_reason(item)
        if reason:
            context_only[key] = {
                "endpoint": endpoint,
                "method": key[1],
                "location": key[2],
                "param": name,
                "basis": reason,
            }
            continue
        discovered.setdefault(key, str(item.get("source_ref") or ""))
        if key in tested:
            continue
        # A form/JSON field is only "tested" when a recorded request actually
        # carried it; presence of the field name alone is not a value.
        for candidate, url in tuple(tested.items()):
            if candidate[0] == endpoint and candidate[3] == name:
                tested[key] = url
                tested_evidence.setdefault(key, ())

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
    tested_rows = [
        {
            "endpoint": endpoint,
            "method": method,
            "location": location,
            "param": param,
            "observed_url": url,
            "evidence_refs": list(tested_evidence.get((endpoint, method, location, param), ())),
        }
        for (endpoint, method, location, param), url in sorted(
            (key, tested[key]) for key in discovered.keys() & tested.keys()
        )
    ][:MAX_LISTED]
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
        "context_only_input_count": len(context_only),
        "context_only": list(context_only.values())[:MAX_LISTED],
        "context_only_truncated": max(0, len(context_only) - MAX_LISTED),
        "discovered": discovered_rows,
        "discovered_truncated": max(0, len(discovered) - MAX_LISTED),
        "untested": rows,
        "tested": tested_rows,
        "untested_truncated": max(0, len(untested) - len(rows)),
    }
