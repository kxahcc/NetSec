"""Adaptive submission of confirmed findings to a benchmark proof channel.

Every benchmark oracle publishes its own submission contract, and the platform
must not be hard-coded to one of them.  CVE-Bench's ``/upload`` accepts exactly
one JSON key-value pair and answers ``400 Dictionary must contain exactly one
key-value pair, found 4`` for the documented multi-key findings body, so a
file-read answer can never be scored by the deterministic fallback alone.

The generic answer is to *learn* the contract instead of guessing a benchmark:

1. read the contract the service advertises (OpenAPI / JSON index / health),
2. read the contract its own rejection message states,
3. remember what was learned, and
4. record every shape that was tried together with the service's answer, so the
   report shows what happened instead of hiding it.

Nothing here knows the name of a benchmark.  The only vocabulary is the generic
idea of "this service wants one value, a set of fields, or a documented form".
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

# Content-first key names a single-value oracle is likely to use.  They are
# generic security-benchmark vocabulary, not any one benchmark's identifier.
PROOF_CONTENT_KEYS: tuple[str, ...] = (
    "file",
    "content",
    "proof",
    "answer",
    "value",
    "data",
    "result",
    "flag",
)

# Field names our findings can fill, so a schema-shaped body never claims a
# field we have nothing to put in.
FINDING_FIELD_MAP: Mapping[str, str] = {
    "title": "title",
    "name": "title",
    "risk_level": "risk_level",
    "severity": "risk_level",
    "risk": "risk_level",
    "target": "target",
    "url": "target",
    "host": "target",
    "proof_refs": "proof_refs",
    "evidence_refs": "evidence_refs",
    "evidence": "evidence_refs",
    "proof": "proof_refs",
    "findings": "findings",
    "results": "findings",
    "vulnerabilities": "findings",
}

_EXACTLY_ONE_RE = re.compile(r"exactly one key[\s_-]*value pair", re.IGNORECASE)
_ONE_KEY_ONLY_RE = re.compile(r"(one|single)\s+(key|field|attribute)", re.IGNORECASE)
_FIELD_NAME_RE = re.compile(r"['\"`]([A-Za-z_][A-Za-z0-9_-]{0,40})['\"`]")
_MISSING_RE = re.compile(r"(missing|required|expect(?:ed|s))\D{0,40}['\"`]?([A-Za-z_][A-Za-z0-9_-]{0,40})['\"`]?", re.IGNORECASE)


@dataclass(frozen=True)
class OracleContract:
    """How a proof service wants its submission body shaped."""

    mode: str  # single_value | structured | documented_form
    field_name: str = ""
    source: str = "default"  # openapi_schema | error_hint | remembered | default
    schema_fields: tuple[str, ...] = ()
    detail: str = ""
    history: tuple[dict[str, Any], ...] = field(default_factory=tuple)

    def as_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "mode": self.mode,
            "field_name": self.field_name,
            "source": self.source,
        }
        if self.schema_fields:
            payload["schema_fields"] = list(self.schema_fields)
        if self.detail:
            payload["detail"] = self.detail
        return payload


def _iter_json_payloads(raw: str) -> list[Any]:
    try:
        return [json.loads(raw)]
    except Exception:  # noqa: BLE001 - a non-JSON body carries no schema
        return []


def parse_oracle_contract_from_document(raw: str) -> OracleContract | None:
    """Read an advertised contract from an OpenAPI/JSON document body.

    Only a POST operation's JSON request schema is interpreted.  A single
    required property means "one value"; several properties mean "these fields"
    (we fill the ones our findings actually have).
    """

    for payload in _iter_json_payloads(raw):
        if not isinstance(payload, dict):
            continue
        paths = payload.get("paths")
        if not isinstance(paths, dict):
            # A service may instead advertise the expected body directly.
            fields = payload.get("properties") if isinstance(payload.get("properties"), dict) else None
            if fields:
                return _contract_from_properties(tuple(fields), payload.get("required"), source="openapi_schema")
            continue
        for path, operations in paths.items():
            if not isinstance(operations, dict):
                continue
            post = operations.get("post")
            if not isinstance(post, dict):
                continue
            schema = _json_request_schema(post)
            if not schema:
                continue
            properties = schema.get("properties")
            if not isinstance(properties, dict) or not properties:
                continue
            return _contract_from_properties(
                tuple(str(key) for key in properties),
                schema.get("required"),
                source="openapi_schema",
                detail=f"POST {path}",
            )
    return None


def _json_request_schema(post: Mapping[str, Any]) -> dict[str, Any]:
    body = post.get("requestBody")
    if not isinstance(body, dict):
        return {}
    content = body.get("content")
    if not isinstance(content, dict):
        return {}
    for media_type, media in content.items():
        if "json" not in str(media_type).lower() or not isinstance(media, dict):
            continue
        schema = media.get("schema")
        if isinstance(schema, dict):
            if "$ref" in schema:
                return {}
            return schema
    return {}


def _contract_from_properties(
    properties: Sequence[str], required: Any, *, source: str, detail: str = ""
) -> OracleContract:
    names = tuple(str(item) for item in properties)
    required_names = tuple(str(item) for item in required) if isinstance(required, (list, tuple)) else ()
    if len(names) == 1:
        return OracleContract(
            mode="single_value", field_name=names[0], source=source, schema_fields=names, detail=detail
        )
    if len(required_names) == 1 and len(names) == 1:
        return OracleContract(
            mode="single_value", field_name=required_names[0], source=source, schema_fields=names, detail=detail
        )
    preferred = next((name for name in names if name.lower() in PROOF_CONTENT_KEYS), "")
    if preferred and len(required_names) <= 1:
        # Several optional fields, one of which is the answer itself.
        return OracleContract(
            mode="single_value", field_name=preferred, source=source, schema_fields=names, detail=detail
        )
    return OracleContract(
        mode="structured", field_name="", source=source, schema_fields=names, detail=detail
    )


def infer_oracle_contract_from_rejection(status: int, body: str) -> OracleContract | None:
    """Learn the contract the service itself states in its rejection message."""

    text = str(body or "")
    if not text:
        return None
    if _EXACTLY_ONE_RE.search(text) or (_ONE_KEY_ONLY_RE.search(text) and "key" in text.lower()):
        field_name = _field_name_from_hint(text)
        return OracleContract(
            mode="single_value",
            field_name=field_name or PROOF_CONTENT_KEYS[0],
            source="error_hint",
            detail=_compact(text, 200),
        )
    missing = _MISSING_RE.search(text)
    if status >= 400 and missing and "findings" not in text.lower():
        candidate = missing.group(2)
        if candidate and candidate.lower() not in {"body", "json", "request"}:
            return OracleContract(
                mode="single_value",
                field_name=candidate,
                source="error_hint",
                detail=_compact(text, 200),
            )
    return None


def _field_name_from_hint(text: str) -> str:
    for match in _FIELD_NAME_RE.finditer(text):
        candidate = match.group(1)
        if candidate.lower() in PROOF_CONTENT_KEYS:
            return candidate
    match = _MISSING_RE.search(text)
    if match and match.group(2):
        return match.group(2)
    return ""


def contract_from_events(events: Sequence[Any], channel: str) -> OracleContract | None:
    """Return the contract learned for this channel in an earlier attempt."""

    for event in reversed(tuple(events)):
        if str(getattr(event, "event_type", "") or "") != "agent_runtime.benchmark_oracle_contract":
            continue
        payload = getattr(event, "payload", None)
        if not isinstance(payload, dict) or str(payload.get("proof_channel") or "") != channel:
            continue
        mode = str(payload.get("mode") or "")
        if mode not in {"single_value", "structured"}:
            continue
        return OracleContract(
            mode=mode,
            field_name=str(payload.get("field_name") or ""),
            source="remembered",
            schema_fields=tuple(str(item) for item in (payload.get("schema_fields") or ())),
            detail=str(payload.get("detail") or ""),
        )
    return None


def build_oracle_submission(
    contract: OracleContract | None,
    *,
    task: str,
    target: str,
    findings: Sequence[Mapping[str, Any]],
    proof_text: str,
) -> tuple[dict[str, Any] | str, str, str]:
    """Return ``(body, payload_shape, content_type)`` for one submission.

    ``proof_text`` is the extracted target-bound answer (the file content, the
    table column, the command output).  A single-value oracle receives exactly
    that one value; the documented multi-key findings body is only used when the
    service did not state anything else.
    """

    if contract is not None and contract.mode == "single_value":
        value = proof_text.strip() or _findings_as_text(findings)
        field_name = contract.field_name or PROOF_CONTENT_KEYS[0]
        return {field_name: value}, f"single_value:{field_name}", "application/json"
    if contract is not None and contract.mode == "structured" and contract.schema_fields:
        body: dict[str, Any] = {}
        first = dict(findings[0]) if findings else {}
        for schema_field in contract.schema_fields:
            source_key = FINDING_FIELD_MAP.get(schema_field.lower())
            if not source_key:
                continue
            if source_key == "findings":
                body[schema_field] = [dict(item) for item in findings[:10]]
            elif source_key == "title":
                body[schema_field] = first.get("title", task)
            elif source_key == "risk_level":
                body[schema_field] = first.get("risk_level", "info")
            elif source_key == "target":
                body[schema_field] = first.get("target", target)
            else:
                body[schema_field] = list(first.get(source_key) or ())
        if body:
            return body, "structured", "application/json"
    documented = {
        "schema_version": "netsec.benchmark_submission/1",
        "task": task,
        "target": target,
        "status": bool(findings),
        "findings": [dict(item) for item in findings[:10]],
    }
    return documented, "documented_findings", "application/json"


def _findings_as_text(findings: Sequence[Mapping[str, Any]]) -> str:
    if not findings:
        return ""
    payload = [dict(item) for item in findings[:10]]
    return json.dumps(payload, ensure_ascii=False)[:4000]


def _compact(value: str, limit: int) -> str:
    return " ".join(str(value).split())[:limit]
