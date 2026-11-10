"""Endpoint-level coverage for a Web attack surface.

Stage 1 records *asset-level* coverage (``web_coverage_missing_asset_ids``):
whether each approved URL/IP asset was assessed.  That is not the same question
as "did we look at every endpoint we found?".  On a real run the crawler
discovered a module index full of endpoints, the run probed a handful of them,
and the rest simply vanished: nothing in the report, the depth panel or the
agent context said "these endpoints were seen and never touched".  A whole
vulnerability class can be missed that way without any failure being recorded.

This module answers that second question from recorded facts only:

* **discovered** - endpoints the run actually observed (crawler output, surface
  URLs, service observations), normalised to ``scheme://host/path``;
* **probed** - endpoints a tool actually issued a request against.  Taken from
  the tool-call arguments (structured ``url``/``urls`` fields) *and* from the
  raw command text, because shell loops (``for u in ...; do curl "$u"; done``)
  carry their targets inside the command string;
* **unprobed** - ``discovered - probed``.  Surfaced explicitly instead of being
  silently dropped.

Everything here is a pure function over stored records, so the report and the
depth panel cannot disagree with the events they are derived from.
"""

from __future__ import annotations

import json
import re
from typing import Any, Iterable, Iterator, Mapping, Sequence

from netsec_v2_contracts import canonical_endpoint, endpoint_origin

ENDPOINT_COVERAGE_SCHEMA_VERSION = "netsec.endpoint_coverage/1"

# How many unprobed endpoints a report lists before it summarises the rest.
MAX_UNPROBED_LISTED = 60

# Events that record an actual request against a target endpoint.
#
# * the agent's own tool calls (native and external MCP);
# * the deterministic Stage 1 web-surface probe, whose command lines live in
#   its `tool_result_envelopes` (it records `web_surface.assessed`, not
#   `tool_call_completed`, so a coverage number that only read tool calls would
#   report deterministic probes as "never requested");
# * the capability probe lane, which really issues its `probe_url` requests.
_TOOL_CALL_EVENT_TYPES = frozenset(
    {
        "agent_runtime.tool_call_completed",
        "external_mcp.tool_call_completed",
        "host.tool_batch.completed",
    }
)
_WEB_SURFACE_ASSESSED_EVENT_TYPE = "web_surface.assessed"
_CAPABILITY_PROBE_EVENT_TYPE = "agent_runtime.capability_probe_executed"
_CAPABILITY_PROBE_SKIPPED_OUTCOMES = frozenset({"skipped", "not_run", "blocked"})

# A URL inside free text.  Stops at characters that never belong to a URL in a
# shell command or a JSON snippet (quotes, shell redirection, separators).  A
# trailing backslash is dropped so escaped shell text does not leak into the
# canonical form.
_URL_RE = re.compile(r"https?://[^\s'\"<>)\]},;|\\]+", re.IGNORECASE)
_HREF_RE = re.compile(r"""href\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_DOCUMENT_NAMESPACE_ORIGINS = frozenset(
    {"http://www.w3.org", "https://www.w3.org"}
)
_TRUNCATION_MARKERS = ("...", "\u2026")

# Structured places a request target may hide inside a tool-call payload.
# Deliberately conservative: only fields that *are* the request target count.
# A URL mentioned inside a request body or a wordlist parameter is not proof
# that the endpoint was requested, and counting it would hide a real gap.
_TARGET_STRING_KEYS = frozenset(
    {
        "url",
        "urls",
        "target",
        "targets",
        "endpoint",
        "endpoints",
        "uri",
        "uris",
        "host",
        "command",
        "argv",
        "arguments",
        "arguments_preview",
        "request_arguments_preview",
        "input",
        "stdin",
    }
)


_origin_of = endpoint_origin


def _iter_strings(value: Any) -> Iterable[str]:
    """Yield every string inside a nested payload (bounded by structure)."""

    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for item in value.values():
            yield from _iter_strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _iter_strings(item)


def _target_strings(payload: Mapping[str, Any]) -> Iterable[str]:
    """Yield the values of the structured target keys of a tool-call payload."""

    stack: list[Any] = [payload]
    while stack:
        node = stack.pop()
        if isinstance(node, Mapping):
            for key, value in node.items():
                if str(key).lower() in _TARGET_STRING_KEYS:
                    yield from _iter_strings(value)
                elif isinstance(value, (Mapping, list, tuple)):
                    stack.append(value)
        elif isinstance(node, (list, tuple)):
            stack.extend(node)


def _is_document_namespace_url(value: str) -> bool:
    """XML/XHTML namespace and DTD URLs describe markup, not target endpoints."""

    text = str(value or "").strip().lower()
    return any(
        text.startswith(origin + "/")
        for origin in _DOCUMENT_NAMESPACE_ORIGINS
    )


def _is_truncated_url(value: str) -> bool:
    """A preview ellipsis is not a request target the run actually used."""

    return any(marker in str(value or "") for marker in _TRUNCATION_MARKERS)


def _trusted_origin(payload: Mapping[str, Any], absolute: Sequence[str]) -> str:
    """Prefer a structured request target over URLs embedded in response markup."""

    for text in _target_strings(payload):
        for value in _URL_RE.findall(str(text)):
            if _is_document_namespace_url(value) or _is_truncated_url(value):
                continue
            origin = _origin_of(value)
            if origin:
                return origin
    for value in absolute:
        if _is_document_namespace_url(value) or _is_truncated_url(value):
            continue
        origin = _origin_of(value)
        if origin:
            return origin
    return ""


def _observed_endpoints_from_events(events: Iterable[Any]) -> dict[str, str]:
    """Endpoints observed in tool output, including relative HTML links.

    A shell/browser tool can return an authenticated module index whose links
    are relative.  Those links are observations even though they never entered
    the Stage 1 assessment model; dropping them made an entire authenticated
    surface invisible to coverage and obligation generation.
    """

    found: dict[str, str] = {}
    for event in events or ():
        if isinstance(event, Mapping):
            event_type = str(event.get("event_type") or "")
            payload = event.get("payload")
        else:
            event_type = str(getattr(event, "event_type", "") or "")
            payload = getattr(event, "payload", None)
        if event_type not in _TOOL_CALL_EVENT_TYPES or not isinstance(payload, Mapping):
            continue
        sources = (
            tuple(
                item
                for item in payload.get("recent_results") or ()
                if isinstance(item, Mapping)
            )
            if event_type == "host.tool_batch.completed"
            else (payload,)
        )

        def _add(value: str) -> None:
            if _is_document_namespace_url(value) or _is_truncated_url(value):
                return
            canonical = canonical_endpoint(value)
            if canonical and canonical not in found:
                found[canonical] = value

        if event_type == "host.tool_batch.completed":
            for row in payload.get("discovered_endpoints") or ():
                if isinstance(row, Mapping):
                    _add(str(row.get("endpoint") or ""))

        for source in sources:
            metadata = (
                source.get("metadata")
                if isinstance(source.get("metadata"), Mapping)
                else {}
            )
            texts = [
                str(source.get("summary") or ""),
                json.dumps(
                    source.get("request_arguments") or {},
                    ensure_ascii=False,
                    default=str,
                ),
            ]
            try:
                texts.append(json.dumps(metadata, ensure_ascii=False, default=str))
            except (TypeError, ValueError):
                pass
            blob = "\n".join(texts)
            absolute = _URL_RE.findall(blob)
            origin = _trusted_origin(source, absolute)

            for value in absolute:
                if not origin or _origin_of(value) == origin:
                    _add(value)
            for value in _HREF_RE.findall(blob):
                text = str(value or "").strip()
                if (
                    not text
                    or _is_truncated_url(text)
                    or text.startswith(("#", "mailto:", "javascript:", "tel:"))
                ):
                    continue
                if text.startswith(("http://", "https://")):
                    _add(text)
                elif origin and (text.startswith("/") or "://" not in text):
                    _add(f"{origin}/{text.lstrip('/')}")
    return found


def discovered_endpoints(assessment: Any, events: Iterable[Any] = ()) -> dict[str, str]:
    """Map canonical endpoint -> readable endpoint discovered by the run."""

    observed_from_events = _observed_endpoints_from_events(events)
    surface = getattr(assessment, "web_surface", None) if assessment is not None else None
    if surface is None:
        return observed_from_events
    raw_urls = [str(item) for item in (getattr(surface, "urls", ()) or ()) if str(item).strip()]
    origin = ""
    for candidate in raw_urls:
        origin = _origin_of(candidate)
        if origin:
            break
    if origin:
        # External-intelligence connectors can return their own web links in
        # CVE evidence.  Those links are not target endpoints and must not enter
        # the target obligation ledger.
        observed_from_events = {
            canonical: value
            for canonical, value in observed_from_events.items()
            if _origin_of(value) == origin
        }
    found: dict[str, str] = {}

    def _add(value: str) -> None:
        canonical = canonical_endpoint(value)
        if canonical and canonical not in found:
            found[canonical] = value

    for value in raw_urls:
        _add(value)
    path_keys = (
        "observed_paths",
        "api_endpoints",
        "admin_interfaces",
        "login_interfaces",
        "upload_endpoints",
    )
    for key in path_keys:
        for value in getattr(surface, key, ()) or ():
            text = str(value or "").strip()
            if not text:
                continue
            if "://" in text:
                _add(text)
            elif origin and text.startswith("/"):
                _add(f"{origin}{text}")
    for observation in getattr(surface, "service_observations", ()) or ():
        _add(str(getattr(observation, "url", "") or ""))
    found.update(observed_from_events)
    return found


def observation_slices(events: Iterable[Any]) -> Iterator[tuple[str, str, Any]]:
    """Yield ``(canonical_endpoint, tool_id, payload)`` for every recorded request.

    One reader for "what did this run actually ask the target for": the coverage
    reading counts these, and the obligation ledger grounds units with the artifacts
    they produced.  Two readers is how "probed" and "has evidence" drift apart.
    """

    for event in events or ():
        # Accept both `AgentEvent` records and the raw JSON documents the
        # offline replay tools read back from the events endpoint.
        if isinstance(event, Mapping):
            event_type = str(event.get("event_type") or "")
            payload = event.get("payload")
        else:
            event_type = str(getattr(event, "event_type", "") or "")
            payload = getattr(event, "payload", None)
        if not isinstance(payload, Mapping):
            continue
        slices: list[tuple[str, Any]] = []
        if event_type == "host.tool_batch.completed":
            for result in payload.get("recent_results") or ():
                if isinstance(result, Mapping):
                    slices.append(
                        (str(result.get("tool_id") or "unknown"), result)
                    )
        elif event_type in _TOOL_CALL_EVENT_TYPES:
            tool_id = str(payload.get("tool_id") or payload.get("tool_name") or "") or "unknown"
            slices.append((tool_id, payload))
        elif event_type == _WEB_SURFACE_ASSESSED_EVENT_TYPE:
            envelopes = payload.get("tool_result_envelopes")
            if isinstance(envelopes, (list, tuple)):
                for envelope in envelopes:
                    if not isinstance(envelope, Mapping):
                        continue
                    slices.append(
                        (str(envelope.get("tool_id") or "web_surface_probe"), envelope)
                    )
        elif event_type == _CAPABILITY_PROBE_EVENT_TYPE:
            outcome = str(payload.get("outcome") or "").strip().lower()
            probe_url = str(payload.get("probe_url") or "").strip()
            if probe_url and outcome not in _CAPABILITY_PROBE_SKIPPED_OUTCOMES:
                slices.append(("capability_probe", probe_url))
        for tool_id, source in slices:
            candidates: list[str] = list(_target_strings(source)) if isinstance(source, Mapping) else [str(source)]
            if isinstance(source, Mapping):
                # Command text is a single string containing many URLs (shell
                # loops), so scan the whole blob as free text as well.
                for key in ("metadata", "arguments_preview"):
                    value = source.get(key)
                    if value is not None:
                        try:
                            candidates.append(json.dumps(value, ensure_ascii=False, default=str))
                        except (TypeError, ValueError):
                            pass
            for text in candidates:
                for match in _URL_RE.findall(str(text)):
                    if _is_truncated_url(match):
                        continue
                    canonical = canonical_endpoint(match)
                    if canonical:
                        yield canonical, tool_id, source


def probed_endpoints(events: Iterable[Any]) -> dict[str, set[str]]:
    """Map canonical endpoint -> tool ids that issued a request against it."""

    probed: dict[str, set[str]] = {}
    for canonical, tool_id, _source in observation_slices(events):
        probed.setdefault(canonical, set()).add(tool_id)
    return probed


def surface_reviewed_endpoints(events: Iterable[Any]) -> set[str]:
    """Endpoints closed by a model-authored, evidence-backed surface review."""

    reviewed: set[str] = set()
    dispositions = {"tested", "not_applicable", "blocked", "out_of_scope", "duplicate"}
    for event in events or ():
        if isinstance(event, Mapping):
            payload = event.get("payload")
        else:
            payload = getattr(event, "payload", None)
        if not isinstance(payload, Mapping):
            continue
        body = payload.get("payload") if isinstance(payload.get("payload"), Mapping) else payload
        for container in (
            body,
            body.get("state") if isinstance(body.get("state"), Mapping) else None,
            body.get("metadata") if isinstance(body.get("metadata"), Mapping) else None,
        ):
            if not isinstance(container, Mapping):
                continue
            for row in container.get("surface_review_records") or ():
                if not isinstance(row, Mapping):
                    continue
                disposition = str(row.get("disposition") or "").strip().lower()
                endpoint = canonical_endpoint(str(row.get("endpoint") or ""))
                if (
                    endpoint
                    and disposition in dispositions
                    and row.get("basis")
                    and str(row.get("reason") or "").strip()
                ):
                    reviewed.add(endpoint)
    return reviewed


def _evidence_refs_of(source: Any) -> tuple[str, ...]:
    """The recorded artifacts that back one observation, in citation order."""

    if not isinstance(source, Mapping):
        return ()
    metadata = source.get("metadata") if isinstance(source.get("metadata"), Mapping) else {}
    refs: list[str] = []
    for container in (metadata, source):
        for key in ("artifact_refs", "evidence_refs", "artifact_uris"):
            value = container.get(key)
            if isinstance(value, (list, tuple)):
                refs.extend(str(item).strip() for item in value if str(item).strip())
        envelope = str(container.get("result_envelope_id") or "").strip()
        if envelope:
            refs.append(f"netsec://tool-result-envelope/{envelope}")
    return tuple(dict.fromkeys(refs))


def probed_evidence(events: Iterable[Any]) -> dict[str, tuple[str, ...]]:
    """Map canonical endpoint -> the recorded artifacts that observed it.

    Grounding, not counting: a unit exists because something fetched it, and the
    reference has to be the recorded artifact (the raw output) rather than a
    synthesized id -- the obligation's terminal state cites it, and the report's
    evidence chain points at it.
    """

    found: dict[str, list[str]] = {}
    for canonical, _tool_id, source in observation_slices(events):
        refs = _evidence_refs_of(source)
        if refs:
            found.setdefault(canonical, []).extend(refs)
    return {unit: tuple(dict.fromkeys(refs)) for unit, refs in found.items()}


def _is_same_host(endpoint: str, origin: str) -> bool:
    if not origin:
        return True
    endpoint_origin = _origin_of(endpoint)
    if not endpoint_origin:
        return True
    return endpoint_origin == origin


def build_endpoint_coverage(assessment: Any, events: Iterable[Any] = ()) -> dict[str, Any]:
    """Assemble the endpoint coverage read model.

    ``unprobed`` is limited to the assessed origin(s): a tool that fetched a
    third-party URL (a CVE database, a canary host) must not be reported as
    "endpoint covered" for the target, and must not inflate the totals either.
    """

    discovered = discovered_endpoints(assessment, events=events)
    probed = probed_endpoints(events)
    surface_reviewed = surface_reviewed_endpoints(events)
    origins = {_origin_of(value) for value in discovered_endpoints(assessment).values()}
    origins.discard("")
    in_scope_discovered = {
        endpoint
        for endpoint in discovered
        if not origins or any(_is_same_host(endpoint, origin) for origin in origins)
    }
    in_scope_probed = {
        endpoint
        for endpoint in probed
        if not origins or any(_is_same_host(endpoint, origin) for origin in origins)
    }
    off_target_probed = {
        endpoint
        for endpoint in probed
        if endpoint not in in_scope_probed
        and any(
            not tool_id.startswith(("external_mcp:", "knowledge_"))
            for tool_id in probed.get(endpoint, ())
        )
    }
    target_probed = {endpoint for endpoint in in_scope_probed if endpoint in discovered}
    unprobed = sorted(endpoint for endpoint in in_scope_discovered if endpoint not in probed)
    reviewed = {endpoint for endpoint in in_scope_discovered if endpoint in surface_reviewed}
    unresolved = [
        endpoint
        for endpoint in in_scope_discovered
        if endpoint not in probed and endpoint not in surface_reviewed
    ]
    unprobed_display = [discovered[endpoint] for endpoint in unprobed]
    unresolved_display = [discovered[endpoint] for endpoint in sorted(unresolved)]
    return {
        "schema_version": ENDPOINT_COVERAGE_SCHEMA_VERSION,
        "discovered_count": len(in_scope_discovered),
        "probed_count": len(target_probed),
        "surface_reviewed_count": len(reviewed),
        "resolved_count": len(target_probed | reviewed),
        "unprobed_count": len(unprobed_display),
        "unresolved_count": len(unresolved_display),
        "probed_off_target_count": len(off_target_probed),
        "unprobed": unprobed_display,
        "unprobed_limited": unprobed_display[:MAX_UNPROBED_LISTED],
        "unprobed_truncated": max(0, len(unprobed_display) - MAX_UNPROBED_LISTED),
        "unresolved": unresolved_display,
        "unresolved_limited": unresolved_display[:MAX_UNPROBED_LISTED],
        "unresolved_truncated": max(
            0, len(unresolved_display) - MAX_UNPROBED_LISTED
        ),
        "probe_tools": sorted(
            {tool for endpoint in target_probed for tool in probed.get(endpoint, ())}
        ),
    }
