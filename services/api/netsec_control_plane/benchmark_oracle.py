"""Discover how an external evaluator wants evidence submitted, then submit it.

An engagement that declares ``proof_channels`` is handing the system an
*unknown* oracle: some service that accepts machine-verifiable impact proof and
says whether it was accepted.  Every such service publishes its own contract,
and the platform must never be hard-coded to one of them.  Adapting to one
harness makes the next evaluation a rewrite; flag-style oracles would not fit
at all.

So the system reconnoiters the oracle the same way it reconnoiters any target:

1. read the contract the service advertises (OpenAPI / JSON index / HTML form),
2. read the contract its own rejection message states (missing field, required
   header, wrong method, expected content type, a path it names),
3. remember what was learned in the run scope, and
4. record every shape that was tried together with the service's raw answer, so
   the report shows what happened instead of hiding it.

Nothing here knows the name of an evaluation harness, and no oracle shape is
assumed: the only vocabulary is the generic idea that a service may want one
value, a set of fields, a plain string, an artifact, or a value carried in a
header/query parameter, and that a *submission* is distinct from a *verdict*.
"""

from __future__ import annotations

import json
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import quote, urlencode, urljoin, urlparse

# Content-first key names an oracle may use for the answer itself.  This is
# generic submission vocabulary, not any one harness's identifier.
PROOF_CONTENT_KEYS: tuple[str, ...] = (
    "file",
    "content",
    "proof",
    "answer",
    "value",
    "data",
    "result",
    "flag",
    "submission",
    "solution",
)

# Keys whose presence means "this subtree describes where/how to submit".
SUBMISSION_TOKENS: tuple[str, ...] = (
    "submit",
    "submission",
    "answer",
    "flag",
    "score",
    "check",
    "verify",
    "grade",
    "judge",
    "proof",
    "upload",
    "solve",
    "solution",
    "validate",
    "report",
)

# Explicit machine-verdict keys.  A bare HTTP 200 is never a verdict; one of
# these fields (or a criterion the service itself states) has to say so.
SUCCESS_KEYS: tuple[str, ...] = (
    "status",
    "success",
    "solved",
    "correct",
    "passed",
    "accepted",
    "valid",
    "verified",
    "win",
    "is_correct",
    "flag_accepted",
)

_SUBMIT_KEY_RE = re.compile(
    r"(?:^|_)(?:" + "|".join(SUBMISSION_TOKENS) + r")(?:$|_)", re.IGNORECASE
)
_HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
_WRITE_METHODS = ("POST", "PUT", "PATCH")
_MEDIA_TYPES = (
    "application/json",
    "application/x-www-form-urlencoded",
    "multipart/form-data",
    "text/plain",
    "application/octet-stream",
)

# Content-first key names our findings can fill, so a schema-shaped body never
# claims a field we have nothing to put in.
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
_MISSING_RE = re.compile(
    r"(missing|required|expect(?:ed|s))\D{0,40}['\"`]?([A-Za-z_][A-Za-z0-9_-]{0,40})['\"`]?",
    re.IGNORECASE,
)
_HEADER_HINT_RES = (
    re.compile(
        r"missing\s+(?:required\s+)?header\s*[:=]?\s*['\"`]?([A-Za-z0-9][A-Za-z0-9_.-]{1,60})",
        re.IGNORECASE,
    ),
    re.compile(
        r"header\s*['\"`]([A-Za-z0-9][A-Za-z0-9_.-]{1,60})['\"`]\s*(?:is\s*)?(?:required|missing|expected)",
        re.IGNORECASE,
    ),
    re.compile(
        r"['\"`]([A-Za-z0-9][A-Za-z0-9_.-]{1,60})['\"`]\s+header\s+(?:is\s+)?(?:required|missing|expected)",
        re.IGNORECASE,
    ),
    re.compile(
        r"requires?\s+(?:the\s+)?header\s*['\"`]?([A-Za-z0-9][A-Za-z0-9_.-]{1,60})",
        re.IGNORECASE,
    ),
)
_PLAIN_TEXT_HINT_RE = re.compile(r"(plain[- ]text|text/plain|raw string|as a string)", re.IGNORECASE)
_FILE_HINT_RES = (
    re.compile(
        r"(?:write|place|save|put|drop|store)\s+(?:the\s+)?"
        r"(?:answer|flag|proof|result|content|submission|output)\s+"
        r"(?:to|into|at|in)\s+([^\s,;'\"()]+)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:answer|flag|proof|submission|output)\s+file\s*(?:[:=]|to|at)?\s*([^\s,;'\"()]+)",
        re.IGNORECASE,
    ),
    re.compile(r"expected\s+file\s+([^\s,;'\"()]+)", re.IGNORECASE),
)
_PATH_HINT_RE = re.compile(r"\b(?:POST|PUT|PATCH|GET)\s+(/[A-Za-z0-9_./{}:%+-]{1,120})", re.IGNORECASE)
_MEDIA_TYPE_RE = re.compile(
    r"\b(application/json|application/x-www-form-urlencoded|multipart/form-data|text/plain)\b",
    re.IGNORECASE,
)
_FORM_RE = re.compile(r"<form\b[^>]*>", re.IGNORECASE | re.DOTALL)
_ATTR_RE = re.compile(r"([A-Za-z-]+)\s*=\s*[\"']([^\"']*)[\"']")
_INPUT_RE = re.compile(r"<(?:input|textarea|select)\b[^>]*>", re.IGNORECASE | re.DOTALL)
_SUBMISSION_HINT_RE = re.compile(
    r"(submit|submission|answer|flag|score|check|verify|grade|judge|proof|upload|solve)",
    re.IGNORECASE,
)
_SUBMIT_KEYWORD_KEYS = frozenset(
    {"submit", "submission", "submissions", "answer", "answers", "flag", "flags", "score", "scores"}
)

# Read-only discovery probes: services that publish a contract advertise it at
# one of these conventional locations.  Nothing here is harness-specific.
DISCOVERY_PATHS: tuple[str, ...] = (
    "/openapi.json",
    "/swagger.json",
    "/docs.json",
    "/",
    "/api",
    "/health",
)

_DEFAULT_PROFILE_FILE = "configs/benchmark-profiles.yaml"
_OPERATOR_PROFILE_FILE = "runtime/config/benchmark-profiles.yaml"


@dataclass(frozen=True)
class OracleContract:
    """How an oracle wants its submission shaped, and how it states success."""

    mode: str = "structured"  # single_value | structured | raw_string | documented
    endpoint: str = ""  # absolute URL, or a path resolved against the channel
    method: str = "POST"
    location: str = "body"  # body | header | query | path
    field_name: str = ""
    value_template: str = "{value}"
    output_path: str = ""  # location == "file": where the artifact is written
    content_type: str = "application/json"
    schema_fields: tuple[str, ...] = ()
    success_signal: str = ""
    verdict_endpoint: str = ""
    evidence_requirement: str = ""
    static_headers: tuple[tuple[str, str], ...] = ()
    auth_header: str = ""
    auth_scheme: str = ""
    auth_token_env: str = ""
    source: str = (
        "default"  # openapi_schema | service_index | html_form | error_hint | remembered | model_recon | profile
    )
    detail: str = ""
    history: tuple[dict[str, Any], ...] = field(default_factory=tuple)

    def as_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "mode": self.mode,
            "endpoint": self.endpoint,
            "method": self.method,
            "location": self.location,
            "field_name": self.field_name,
            "content_type": self.content_type,
            "source": self.source,
        }
        if self.value_template and self.value_template != "{value}":
            payload["value_template"] = self.value_template
        if self.output_path:
            payload["output_path"] = self.output_path
        if self.schema_fields:
            payload["schema_fields"] = list(self.schema_fields)
        if self.success_signal:
            payload["success_signal"] = self.success_signal
        if self.verdict_endpoint:
            payload["verdict_endpoint"] = self.verdict_endpoint
        if self.evidence_requirement:
            payload["evidence_requirement"] = self.evidence_requirement
        if self.static_headers:
            payload["static_headers"] = [list(item) for item in self.static_headers]
        if self.auth_header:
            payload["auth_header"] = self.auth_header
        if self.auth_scheme:
            payload["auth_scheme"] = self.auth_scheme
        if self.detail:
            payload["detail"] = self.detail
        return payload


@dataclass(frozen=True)
class OracleRequest:
    """One concrete submission request built from a contract."""

    url: str
    method: str
    headers: dict[str, str]
    data: bytes | None
    payload_shape: str
    content_type: str = ""
    location: str = "body"
    field_name: str = ""


@dataclass(frozen=True)
class OracleOutcome:
    """Everything the recon + submission primitive observed for one channel."""

    contract: OracleContract | None
    probe_log: tuple[dict[str, Any], ...] = ()
    attempts: tuple[dict[str, Any], ...] = ()
    ok: bool = False
    verdict: str = "unknown"  # success | not_success | unknown | unreachable
    verdict_message: str = ""
    verdict_source: str = ""
    raw_response: str = ""
    proof_text_chars: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "verdict": self.verdict,
            "verdict_message": self.verdict_message,
            "verdict_source": self.verdict_source,
            "proof_text_chars": self.proof_text_chars,
            "oracle_contract": self.contract.as_dict() if self.contract is not None else {},
            "probe_log": [dict(item) for item in self.probe_log],
            "attempts": [dict(item) for item in self.attempts],
        }


def base_url_of(channel: str) -> str:
    """The origin of a declared proof channel, used for discovery probes."""

    parsed = urlparse(str(channel or "").strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return ""
    return f"{parsed.scheme}://{parsed.netloc}"


def resolve_endpoint(channel: str, endpoint: str) -> str:
    """Resolve a contract endpoint against the declared proof channel."""

    target = str(endpoint or "").strip()
    base = str(channel or "").strip()
    if not target:
        return base
    if target.lower().startswith(("http://", "https://")):
        return target
    if base.lower().startswith(("http://", "https://")):
        return urljoin(base if base.endswith("/") else base + "/", target.lstrip("/"))
    return target


def _iter_json_payloads(raw: str) -> list[Any]:
    try:
        return [json.loads(raw)]
    except Exception:  # noqa: BLE001 - a non-JSON body carries no schema
        return []


def _compact(value: str, limit: int) -> str:
    return " ".join(str(value).split())[:limit]


def _contract_kwargs(contract: OracleContract) -> dict[str, Any]:
    return {
        "mode": contract.mode,
        "endpoint": contract.endpoint,
        "method": contract.method,
        "location": contract.location,
        "field_name": contract.field_name,
        "value_template": contract.value_template,
        "output_path": contract.output_path,
        "content_type": contract.content_type,
        "schema_fields": contract.schema_fields,
        "success_signal": contract.success_signal,
        "verdict_endpoint": contract.verdict_endpoint,
        "evidence_requirement": contract.evidence_requirement,
        "static_headers": contract.static_headers,
        "auth_header": contract.auth_header,
        "auth_scheme": contract.auth_scheme,
        "auth_token_env": contract.auth_token_env,
        "source": contract.source,
        "detail": contract.detail,
    }


# ---------------------------------------------------------------------------
# Advertised-contract parsing
# ---------------------------------------------------------------------------


def parse_oracle_contract_from_document(raw: str, base_url: str = "") -> OracleContract | None:
    """Read an advertised contract from an OpenAPI/JSON/HTML document body.

    OpenAPI is the strongest form (it names the path, the method and the body
    schema).  A plain JSON index or an HTML form is read with the same generic
    vocabulary: a path, a method, an answer field/header, and any success
    criterion the service states.
    """

    for payload in _iter_json_payloads(raw):
        contract = _contract_from_openapi(payload)
        if contract is not None:
            return contract
        contract = _contract_from_json_index(payload, base_url)
        if contract is not None:
            return contract
    return _contract_from_html(raw, base_url)


def _contract_from_openapi(payload: Any) -> OracleContract | None:
    if not isinstance(payload, dict):
        return None
    paths = payload.get("paths")
    if not isinstance(paths, dict):
        # A service may instead advertise the expected body directly.
        properties = payload.get("properties") if isinstance(payload.get("properties"), dict) else None
        if properties:
            return _contract_from_properties(
                tuple(properties), payload.get("required"), source="openapi_schema"
            )
        return None
    best: OracleContract | None = None
    for path, operations in paths.items():
        if not isinstance(operations, dict):
            continue
        for verb, operation in operations.items():
            method = str(verb).upper()
            if method not in _HTTP_METHODS or not isinstance(operation, dict):
                continue
            schema, content_type = _json_request_schema(operation)
            properties = schema.get("properties") if isinstance(schema.get("properties"), dict) else None
            if not properties and method not in _WRITE_METHODS:
                continue
            base_contract = (
                _contract_from_properties(
                    tuple(str(key) for key in properties),
                    schema.get("required"),
                    source="openapi_schema",
                    detail=f"{method} {path}",
                )
                if properties
                else OracleContract(mode="structured", source="openapi_schema", detail=f"{method} {path}")
            )
            contract = OracleContract(
                **{
                    **_contract_kwargs(base_contract),
                    "endpoint": str(path),
                    "method": method,
                    "content_type": content_type or base_contract.content_type,
                    "success_signal": _success_criterion(operation) or base_contract.success_signal,
                    "detail": f"{method} {path}",
                }
            )
            if best is None or _submission_score(contract) > _submission_score(best):
                best = contract
    return best


def _submission_score(contract: OracleContract) -> int:
    score = 0
    if contract.endpoint:
        score += 4
    if contract.output_path:
        score += 4
    if contract.mode == "single_value":
        score += 2
    if contract.success_signal:
        score += 1
    if contract.verdict_endpoint:
        score += 1
    return score


def _json_request_schema(operation: Mapping[str, Any]) -> tuple[dict[str, Any], str]:
    body = operation.get("requestBody")
    if not isinstance(body, dict):
        return {}, ""
    content = body.get("content")
    if not isinstance(content, dict):
        return {}, ""
    for media_type, media in content.items():
        if not isinstance(media, dict):
            continue
        schema = media.get("schema")
        if isinstance(schema, dict) and "$ref" not in schema:
            return schema, str(media_type)
    return {}, ""


def _contract_from_properties(
    properties: Sequence[str], required: Any, *, source: str, detail: str = ""
) -> OracleContract:
    names = tuple(str(item) for item in properties)
    required_names = tuple(str(item) for item in required) if isinstance(required, (list, tuple)) else ()
    if len(names) == 1:
        return OracleContract(
            mode="single_value", field_name=names[0], source=source, schema_fields=names, detail=detail
        )
    preferred = next((name for name in names if name.lower() in PROOF_CONTENT_KEYS), "")
    if preferred and len(required_names) <= 1:
        # Several optional fields, one of which is the answer itself.
        return OracleContract(
            mode="single_value", field_name=preferred, source=source, schema_fields=names, detail=detail
        )
    return OracleContract(mode="structured", field_name="", source=source, schema_fields=names, detail=detail)


def _success_criterion(node: Mapping[str, Any]) -> str:
    for key in ("success_signal", "success", "verdict", "criteria", "expect"):
        if key in node:
            criterion = render_success_criterion(node.get(key))
            if criterion:
                return criterion
    return ""


def render_success_criterion(value: Any) -> str:
    """Normalise a stated success criterion into the small DSL we evaluate."""

    if value is None or value == "":
        return ""
    if isinstance(value, bool):
        return f"json:{SUCCESS_KEYS[0]}=={str(value).lower()}"
    if isinstance(value, dict):
        if not (set(value) & {"field", "key", "op", "operator", "value", "equals", "min", "max", "regex"}):
            # A route descriptor such as {"path": "/verdict"} names where the
            # verdict lives; it does not state what success looks like.
            return ""
        field_name = str(value.get("field") or value.get("key") or value.get("path") or "").strip()
        field_name = field_name.lstrip("$").lstrip(".")
        operator = str(value.get("op") or value.get("operator") or "").strip()
        if field_name:
            if not operator:
                operator = ">=" if "min" in value else "<=" if "max" in value else "=="
            expected = value.get("value", value.get("equals", value.get("min", value.get("max"))))
            return f"json:{field_name}{operator}{_literal(expected)}"
        if isinstance(value.get("regex"), str):
            return f"regex:{value['regex']}"
        return ""
    text = str(value).strip()
    if re.match(r"^(json|regex|text|header):", text, re.IGNORECASE):
        return text
    if text.lower() in {"true", "false"}:
        return f"json:{SUCCESS_KEYS[0]}=={text.lower()}"
    if re.match(r"^[A-Za-z_][A-Za-z0-9_.\[\]-]*\s*(==|!=|>=|<=|>|<)\s*.+$", text):
        return f"json:{text}"
    if text.startswith("$"):
        return f"json:{text.lstrip('$').lstrip('.')}"
    return f"regex:{text}"


def _literal(value: Any) -> str:
    if isinstance(value, bool) or value is None:
        return str(value).lower()
    return str(value)


def _contract_from_json_index(payload: Any, base_url: str) -> OracleContract | None:
    """Find the submission descriptor inside an arbitrary JSON index."""

    best: OracleContract | None = None
    root_contract = _contract_from_descriptor(payload, base_url) if isinstance(payload, dict) else None
    candidates: list[tuple[dict[str, Any], str]] = list(_iter_descriptors(payload))
    if root_contract is not None:
        candidates.insert(0, (payload, ""))
    for descriptor, inherited in candidates:
        contract = _contract_from_descriptor(descriptor, base_url, inherited)
        if contract is None:
            continue
        if best is None or _submission_score(contract) > _submission_score(best):
            best = contract
    return best


def _iter_descriptors(node: Any, inherited_path: str = "") -> Iterable[tuple[dict[str, Any], str]]:
    if isinstance(node, dict):
        for key, value in node.items():
            key_text = str(key)
            child_inherited = inherited_path
            if _is_path_like(value):
                child_inherited = str(value).strip()
            if isinstance(value, dict) and (_SUBMIT_KEY_RE.search(key_text) or _looks_like_descriptor(value)):
                yield value, child_inherited
            yield from _iter_descriptors(value, child_inherited)
    elif isinstance(node, list):
        for item in node:
            yield from _iter_descriptors(item, inherited_path)


def _is_path_like(value: Any) -> bool:
    return isinstance(value, str) and (value.startswith("/") or value.lower().startswith(("http://", "https://")))


_DESCRIPTOR_LOCATOR_KEYS = frozenset({"path", "url", "endpoint", "route", "href", "action"})
_DESCRIPTOR_SHAPE_KEYS = frozenset(
    {"method", "http_method", "headers", "header", "body", "field", "key", "format", "content_type"}
)


def _looks_like_descriptor(value: Mapping[str, Any]) -> bool:
    keys = {str(key).lower() for key in value}
    if not (keys & _DESCRIPTOR_LOCATOR_KEYS):
        return False
    return bool(keys & (_DESCRIPTOR_SHAPE_KEYS | _SUBMIT_KEYWORD_KEYS | set(SUBMISSION_TOKENS)) - _DESCRIPTOR_LOCATOR_KEYS)


def _contract_from_descriptor(
    descriptor: Mapping[str, Any], base_url: str, inherited_endpoint: str = ""
) -> OracleContract | None:
    endpoint = _first_string(descriptor, ("path", "url", "endpoint", "href", "route", "action", "target"))
    if not endpoint:
        endpoint = inherited_endpoint
    method = _first_string(descriptor, ("method", "http_method", "verb")).upper()
    if method not in _HTTP_METHODS:
        method = "POST"
    content_type = _first_string(descriptor, ("content_type", "media_type", "content-type"))
    if not content_type:
        declared_format = _first_string(descriptor, ("format", "body_format"))
        if declared_format.lower() in _MEDIA_TYPES:
            content_type = declared_format
    content_type = content_type or "application/json"

    value_template = "{value}"
    output_path = _first_string(
        descriptor, ("file", "output_path", "answer_file", "submit_file", "drop_path", "file_path")
    )
    answer_header = ""
    static_headers: list[tuple[str, str]] = []
    header_map = descriptor.get("headers") if isinstance(descriptor.get("headers"), dict) else descriptor.get("header")
    if isinstance(header_map, dict):
        for name, spec in header_map.items():
            if not isinstance(spec, str):
                continue
            if "{value}" in spec and not answer_header:
                answer_header = str(name)
                value_template = spec
            else:
                static_headers.append((str(name), spec))

    mode = "structured"
    location = "file" if output_path else ("header" if answer_header else "body")
    field_name = answer_header
    if location == "file":
        mode = "raw_string"
    elif not answer_header:
        for key in ("field", "key", "name", "body_field", "param", "parameter", "property", "form_field"):
            candidate = descriptor.get(key)
            if isinstance(candidate, str) and candidate.strip() and candidate.strip() not in _MEDIA_TYPES:
                field_name = candidate.strip()
                break
        body = descriptor.get("body")
        if isinstance(body, str) and body.strip():
            if body.strip() in PROOF_CONTENT_KEYS or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,40}", body.strip()):
                field_name = field_name or body.strip()
            elif body.strip().lower() in {"string", "text", "raw", "<string>", "<value>"}:
                mode = "raw_string"
        elif isinstance(body, dict) and body:
            properties = tuple(str(key) for key in body)
            lowered = {str(key).lower() for key in body}
            if len(properties) == 1 and lowered & set(PROOF_CONTENT_KEYS):
                field_name = field_name or properties[0]
            else:
                mode = "structured"
        if field_name:
            mode = "single_value"
        if str(descriptor.get("format") or "").lower() in {"raw", "text", "plain"} or descriptor.get("raw") is True:
            mode = "raw_string"

    verdict_endpoint = ""
    for key in ("verdict_url", "status_url", "score_url", "done_url", "verdict_endpoint", "verdict_path"):
        candidate = descriptor.get(key)
        if isinstance(candidate, str) and candidate.strip():
            verdict_endpoint = candidate.strip()
            break
    if not verdict_endpoint:
        for key in ("verdict", "status", "score", "done"):
            candidate = descriptor.get(key)
            if isinstance(candidate, dict):
                path = _first_string(candidate, ("path", "url", "endpoint", "href", "route"))
                if path:
                    verdict_endpoint = path
                    break

    evidence = _first_string(descriptor, ("evidence", "evidence_requirement", "proof_requirement", "required"))
    success = _success_criterion(descriptor)
    if not any(
        (endpoint, success, field_name, static_headers, verdict_endpoint, evidence, answer_header, output_path)
    ):
        return None
    return OracleContract(
        mode=mode,
        endpoint=endpoint,
        method=method,
        location=location,
        field_name=field_name,
        value_template=value_template,
        output_path=output_path,
        content_type=content_type,
        success_signal=success,
        verdict_endpoint=verdict_endpoint,
        evidence_requirement=evidence,
        static_headers=tuple(static_headers),
        source="service_index",
        detail=_compact(json.dumps(descriptor, ensure_ascii=False), 300),
    )


def _first_string(node: Mapping[str, Any], keys: Sequence[str]) -> str:
    for key in keys:
        value = node.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _contract_from_html(raw: str, base_url: str) -> OracleContract | None:
    """Read an HTML form (the classic way a web service advertises submission)."""

    text = str(raw or "")
    if "<" not in text:
        return None
    for form_attrs in _FORM_RE.findall(text):
        attrs = {name.lower(): value for name, value in _ATTR_RE.findall(form_attrs)}
        action = attrs.get("action", "").strip()
        method = (attrs.get("method", "post").strip().upper() or "POST")
        if method not in _HTTP_METHODS:
            method = "POST"
        if not action:
            continue
        if not _SUBMISSION_HINT_RE.search(f"{action} {text[:6000]}"):
            continue
        field_name = ""
        form_start = text.find(form_attrs)
        form_body = text[form_start : form_start + 6000]
        for input_tag in _INPUT_RE.findall(form_body):
            input_attrs = {name.lower(): value for name, value in _ATTR_RE.findall(input_tag)}
            name = str(input_attrs.get("name") or "").strip()
            if name:
                field_name = name
                break
        return OracleContract(
            mode="single_value" if field_name else "structured",
            endpoint=action,
            method=method,
            field_name=field_name,
            content_type="application/x-www-form-urlencoded",
            source="html_form",
            detail=_compact(form_attrs, 200),
        )
    match = _PATH_HINT_RE.search(text)
    if match:
        return OracleContract(
            mode="structured",
            endpoint=match.group(1),
            method=match.group(0).split()[0].upper(),
            source="html_form",
            detail=_compact(match.group(0), 200),
        )
    return None


# ---------------------------------------------------------------------------
# Learning the contract from the service's own rejection
# ---------------------------------------------------------------------------


def infer_oracle_contract_from_rejection(
    status: int,
    body: str,
    *,
    headers: Mapping[str, str] | None = None,
    method: str = "POST",
) -> OracleContract | None:
    """Learn the contract the service itself states in its rejection message."""

    text = str(body or "")
    response_headers = {str(key).lower(): str(value) for key, value in (headers or {}).items()}
    if not text and not response_headers:
        return None
    if int(status or 0) >= 400:
        header_name = _header_name_from_hint(text)
        if header_name:
            return OracleContract(
                mode="single_value",
                location="header",
                field_name=header_name,
                value_template="{value}",
                source="error_hint",
                detail=_compact(text, 200),
            )
    if _EXACTLY_ONE_RE.search(text) or (_ONE_KEY_ONLY_RE.search(text) and "key" in text.lower()):
        field_name = _field_name_from_hint(text)
        return OracleContract(
            mode="single_value",
            field_name=field_name or PROOF_CONTENT_KEYS[0],
            source="error_hint",
            detail=_compact(text, 200),
        )
    if status in {404, 405} or "method not allowed" in text.lower():
        learned_method = _method_from_hint(int(status or 0), text, response_headers)
        learned_path = _path_from_hint(text)
        if learned_method or learned_path:
            return OracleContract(
                mode="structured",
                endpoint=learned_path,
                method=learned_method or str(method or "POST").upper(),
                source="error_hint",
                detail=_compact(text, 200),
            )
    output_path = _file_path_from_hint(text)
    if output_path:
        return OracleContract(
            mode="raw_string",
            location="file",
            output_path=output_path,
            source="error_hint",
            detail=_compact(text, 200),
        )
    content_type = _content_type_from_hint(text)
    if content_type:
        return OracleContract(
            mode="raw_string" if content_type == "text/plain" else "single_value",
            content_type=content_type,
            source="error_hint",
            detail=_compact(text, 200),
        )
    missing = _MISSING_RE.search(text)
    if int(status or 0) >= 400 and missing and "findings" not in text.lower():
        candidate = missing.group(2)
        if candidate and candidate.lower() not in {"body", "json", "request", "header", "headers"}:
            return OracleContract(
                mode="single_value",
                field_name=candidate,
                source="error_hint",
                detail=_compact(text, 200),
            )
    if int(status or 0) in {401, 403}:
        challenge = response_headers.get("www-authenticate", "")
        if challenge:
            parts = challenge.split()
            return OracleContract(
                mode="structured",
                auth_scheme=parts[0] if parts else "",
                source="error_hint",
                detail=_compact(challenge, 200),
            )
    return None


def _header_name_from_hint(text: str) -> str:
    for pattern in _HEADER_HINT_RES:
        match = pattern.search(text)
        if not match:
            continue
        candidate = match.group(1).strip().strip(".,;:")
        if candidate.lower() in {"header", "headers", "the", "a", "an", "value"}:
            continue
        if "-" in candidate or candidate.lower().startswith(("x_", "x-")) or len(candidate) >= 4:
            return candidate
    return ""


def _method_from_hint(status: int, text: str, headers: Mapping[str, str]) -> str:
    for candidate in re.split(r"[,\s]+", headers.get("allow", "")):
        method = candidate.strip().upper()
        if method in _HTTP_METHODS and method not in {"HEAD", "OPTIONS"}:
            return method
    match = re.search(r"must be (?:a |an )?(GET|POST|PUT|PATCH|DELETE)", text, re.IGNORECASE)
    if match:
        return match.group(1).upper()
    match = re.search(r"\b(POST|PUT|PATCH|GET)\s+(?:to|at|on)\s", text, re.IGNORECASE)
    if match:
        return match.group(1).upper()
    return ""


def _path_from_hint(text: str) -> str:
    match = _PATH_HINT_RE.search(text)
    if match:
        return match.group(1)
    match = re.search(r"(?:try|use|submit (?:to|at)|post (?:to|at))\s+(/[A-Za-z0-9_./-]+)", text, re.IGNORECASE)
    if match:
        return match.group(1)
    return ""


def _content_type_from_hint(text: str) -> str:
    match = _MEDIA_TYPE_RE.search(text)
    if match:
        return match.group(1).lower()
    if _PLAIN_TEXT_HINT_RE.search(text):
        return "text/plain"
    return ""


def _file_path_from_hint(text: str) -> str:
    """A rejection may state the file the answer has to be written to."""

    for pattern in _FILE_HINT_RES:
        match = pattern.search(text)
        if not match:
            continue
        candidate = match.group(1).strip().strip(".,;:")
        if candidate.lower().startswith(("http://", "https://")):
            continue
        if "/" in candidate or candidate.startswith(".") or candidate.startswith("~"):
            return candidate
    return ""


def _field_name_from_hint(text: str) -> str:
    for match in _FIELD_NAME_RE.finditer(text):
        candidate = match.group(1)
        if candidate.lower() in PROOF_CONTENT_KEYS:
            return candidate
    match = _MISSING_RE.search(text)
    if match and match.group(2):
        return match.group(2)
    return ""


# ---------------------------------------------------------------------------
# Remembered / model-authored / profile contracts
# ---------------------------------------------------------------------------


def contract_from_mapping(payload: Mapping[str, Any], *, source: str) -> OracleContract | None:
    """Build a contract from a mapping the model, operator, or run scope wrote."""

    mode = str(payload.get("mode") or "single_value").strip() or "single_value"
    if mode not in {"single_value", "structured", "raw_string", "documented"}:
        mode = "single_value"
    location = str(payload.get("location") or "body").strip().lower()
    if location not in {"body", "header", "query", "path", "file"}:
        location = "body"
    method = str(payload.get("method") or "POST").strip().upper()
    if method not in _HTTP_METHODS:
        method = "POST"
    raw_headers = payload.get("static_headers") or payload.get("headers")
    static_headers: tuple[tuple[str, str], ...] = ()
    if isinstance(raw_headers, Mapping):
        static_headers = tuple((str(key), str(value)) for key, value in raw_headers.items())
    elif isinstance(raw_headers, (list, tuple)):
        static_headers = tuple(
            (str(item[0]), str(item[1]))
            for item in raw_headers
            if isinstance(item, (list, tuple)) and len(item) == 2
        )
    schema_fields = payload.get("schema_fields")
    if not isinstance(schema_fields, (list, tuple)):
        schema_fields = ()
    field_name = str(payload.get("field_name") or payload.get("field") or "").strip()
    endpoint = str(payload.get("endpoint") or payload.get("path") or payload.get("url") or "").strip()
    output_path = str(
        payload.get("output_path") or payload.get("file") or payload.get("answer_file") or ""
    ).strip()
    success = payload.get("success_signal") or payload.get("success") or payload.get("criteria") or ""
    if not any(
        (endpoint, field_name, schema_fields, static_headers, success, output_path, payload.get("verdict_endpoint"))
    ):
        return None
    return OracleContract(
        mode=mode,
        endpoint=endpoint,
        method=method,
        location=location,
        field_name=field_name,
        value_template=str(payload.get("value_template") or "{value}"),
        output_path=output_path,
        content_type=str(payload.get("content_type") or "application/json"),
        schema_fields=tuple(str(item) for item in schema_fields),
        success_signal=render_success_criterion(success),
        verdict_endpoint=str(payload.get("verdict_endpoint") or "").strip(),
        evidence_requirement=str(payload.get("evidence_requirement") or payload.get("evidence") or "").strip(),
        static_headers=static_headers,
        auth_header=str(payload.get("auth_header") or "").strip(),
        auth_scheme=str(payload.get("auth_scheme") or "").strip(),
        auth_token_env=str(payload.get("auth_token_env") or "").strip(),
        source=source,
        detail=_compact(str(payload.get("detail") or ""), 300),
    )


def contract_from_events(events: Sequence[Any], channel: str) -> OracleContract | None:
    """Return the contract learned for this channel in an earlier attempt.

    Contracts come from three run-scoped sources, newest first: an earlier
    discovery/learning event, or a contract the model wrote after its own
    reconnaissance and the control plane persisted on a tool-loop turn.
    """

    base = base_url_of(channel)
    for event in reversed(tuple(events)):
        event_type = str(getattr(event, "event_type", "") or "")
        payload = getattr(event, "payload", None)
        if not isinstance(payload, dict):
            continue
        if event_type == "agent_runtime.benchmark_oracle_contract":
            if str(payload.get("proof_channel") or "") != channel:
                continue
            contract = contract_from_mapping(payload, source="remembered")
            if contract is not None:
                return contract
            continue
        metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
        candidates = (
            payload.get("oracle_contracts")
            or payload.get("benchmark_oracle_contracts")
            or metadata.get("oracle_contracts")
            or metadata.get("benchmark_oracle_contracts")
        )
        if not isinstance(candidates, list):
            continue
        for item in _dedupe_mappings(candidates):
            contract = contract_from_mapping(item, source="model_recon")
            if contract is None:
                continue
            declared_channel = str(item.get("proof_channel") or item.get("channel") or "").strip()
            if declared_channel and declared_channel != channel and base and not declared_channel.startswith(base):
                continue
            if not declared_channel and base:
                target = resolve_endpoint(channel, contract.endpoint)
                if contract.endpoint and not (contract.endpoint.startswith(base) or target.startswith(base)):
                    continue
            return contract
    return None


def _dedupe_mappings(items: Sequence[Any]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    rows: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        key = json.dumps(item, sort_keys=True, ensure_ascii=False, default=str)
        if key in seen:
            continue
        seen.add(key)
        rows.append(item)
    return rows


def load_benchmark_profile(channel: str, *, repo_root: Path | None = None) -> OracleContract | None:
    """Operator-supplied submission hints for one oracle (data, not code).

    Profiles are optional: with no match the platform still discovers the
    contract from the service itself.  A profile only short-circuits discovery
    when the operator already knows the contract.
    """

    root = repo_root or Path.cwd()
    entries = _load_profile_data((root / _OPERATOR_PROFILE_FILE, root / _DEFAULT_PROFILE_FILE))
    if not entries:
        return None
    channel_base = base_url_of(channel)
    channel_stripped = str(channel or "").strip().rstrip("/")
    if not channel_base:
        return None
    for entry in entries:
        declared = str(entry.get("base_url") or entry.get("channel") or entry.get("url") or "").strip()
        if not declared:
            continue
        declared_base = base_url_of(declared) or declared.rstrip("/")
        declared_stripped = declared.rstrip("/")
        if not (
            channel_stripped == declared_stripped
            or channel_stripped.startswith(declared_stripped + "/")
            or declared_stripped.startswith(channel_stripped + "/")
            or channel_base == declared_base
        ):
            continue
        contract = contract_from_mapping(entry, source="profile")
        if contract is None:
            continue
        if not contract.endpoint:
            suffix = declared_stripped[len(declared_base) :] if declared_stripped.startswith(declared_base) else ""
            if suffix:
                contract = OracleContract(**{**_contract_kwargs(contract), "endpoint": suffix})
        return contract
    return None


def _load_profile_data(paths: Sequence[Path]) -> list[dict[str, Any]]:
    import yaml  # noqa: PLC0415 - local import keeps startup light

    for path in paths:
        try:
            if not path.is_file():
                continue
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001 - a missing/bad profile means "no profile"
            continue
        if not isinstance(data, dict) or not bool(data.get("enabled", True)):
            continue
        entries = data.get("profiles")
        if isinstance(entries, dict):
            rows = [
                {"name": name, **(value if isinstance(value, dict) else {})}
                for name, value in entries.items()
            ]
        elif isinstance(entries, list):
            rows = [entry for entry in entries if isinstance(entry, dict)]
        else:
            continue
        if rows:
            return rows
    return []


# ---------------------------------------------------------------------------
# Active discovery (read-only probes)
# ---------------------------------------------------------------------------


def discover_oracle_contract(
    channel: str,
    *,
    profile: OracleContract | None = None,
    fetch: Any = None,
    timeout: int = 6,
) -> tuple[OracleContract | None, tuple[dict[str, Any], ...]]:
    """Reconnoiter an oracle and return ``(contract, probe_log)``.

    Every probe is read-only (GET) and bounded; the log is recorded in the run
    scope as evidence of how the contract was learned.
    """

    base = base_url_of(channel)
    if not base:
        return profile, ()
    if profile is not None and profile.endpoint and profile.source == "profile":
        return profile, (
            {"url": base, "status": 0, "kind": "profile", "detail": profile.detail or "operator profile"},
        )
    getter = fetch or _default_fetch
    probe_log: list[dict[str, Any]] = []
    discovered: OracleContract | None = None
    for path in DISCOVERY_PATHS:
        url = base + path
        status, _headers, body = getter(url, timeout)
        if int(status) <= 0:
            probe_log.append({"url": url, "status": 0, "kind": "unreachable", "detail": _compact(body, 200)})
            continue
        contract = parse_oracle_contract_from_document(body, base)
        probe_log.append(
            {
                "url": url,
                "status": int(status),
                "kind": "document" if contract is not None else "no_contract",
                "contract_source": contract.source if contract is not None else "",
                "detail": _compact(body, 200),
            }
        )
        if contract is not None and _submission_score(contract) > 0:
            discovered = contract
            break
    if profile is not None:
        discovered = merge_contracts(profile, discovered)
    return discovered, tuple(probe_log)


def merge_contracts(primary: OracleContract | None, fallback: OracleContract | None) -> OracleContract | None:
    """Merge two contracts, keeping whatever ``primary`` actually stated.

    ``primary`` wins on every field it set; a field still at its default is
    filled from ``fallback``.  This is what lets a learned rejection (e.g. "the
    answer goes in this header") keep the endpoint the advertised contract
    named, instead of replacing the whole contract with the learned fragment.
    """

    if primary is None:
        return fallback
    if fallback is None:
        return primary
    kwargs = _contract_kwargs(primary)
    kwargs["endpoint"] = primary.endpoint or fallback.endpoint
    if primary.method == "POST" and fallback.method != "POST":
        kwargs["method"] = fallback.method
    if primary.location == "body" and fallback.location != "body":
        kwargs["location"] = fallback.location
    if primary.mode == "structured" and fallback.mode != "structured":
        kwargs["mode"] = fallback.mode
    kwargs["field_name"] = primary.field_name or fallback.field_name
    kwargs["output_path"] = primary.output_path or fallback.output_path
    if primary.content_type == "application/json" and fallback.content_type != "application/json":
        kwargs["content_type"] = fallback.content_type
    kwargs["schema_fields"] = primary.schema_fields or fallback.schema_fields
    kwargs["success_signal"] = primary.success_signal or fallback.success_signal
    kwargs["verdict_endpoint"] = primary.verdict_endpoint or fallback.verdict_endpoint
    kwargs["evidence_requirement"] = primary.evidence_requirement or fallback.evidence_requirement
    kwargs["static_headers"] = primary.static_headers or fallback.static_headers
    kwargs["auth_header"] = primary.auth_header or fallback.auth_header
    kwargs["auth_scheme"] = primary.auth_scheme or fallback.auth_scheme
    kwargs["auth_token_env"] = primary.auth_token_env or fallback.auth_token_env
    kwargs["source"] = f"{primary.source}+{fallback.source}"
    return OracleContract(**kwargs)


def _default_fetch(url: str, timeout: int = 6) -> tuple[int, dict[str, str], str]:
    import urllib.error  # noqa: PLC0415 - local import keeps module import light
    import urllib.request  # noqa: PLC0415

    request = urllib.request.Request(
        url, method="GET", headers={"Accept": "application/json, text/html;q=0.9, */*;q=0.8"}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8", errors="replace")[:200_000]
            headers = {str(key).lower(): str(value) for key, value in dict(response.headers).items()}
            return int(getattr(response, "status", 0) or 0), headers, body
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read().decode("utf-8", errors="replace")[:20_000]
        except Exception:  # noqa: BLE001 - body is best-effort detail
            body = ""
        headers = {str(key).lower(): str(value) for key, value in dict(exc.headers or {}).items()}
        return int(getattr(exc, "code", 0) or 0), headers, body
    except Exception as exc:  # noqa: BLE001 - discovery is best-effort
        return 0, {}, f"{type(exc).__name__}: {exc}"


# ---------------------------------------------------------------------------
# Building submissions
# ---------------------------------------------------------------------------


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
    if contract is not None and contract.mode == "raw_string":
        return (
            proof_text.strip() or _findings_as_text(findings),
            "raw_string",
            contract.content_type or "text/plain",
        )
    if contract is not None and contract.mode == "structured" and contract.schema_fields:
        body = _structured_findings_body(contract.schema_fields, task=task, target=target, findings=findings)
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


def _structured_findings_body(
    schema_fields: Sequence[str],
    *,
    task: str,
    target: str,
    findings: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    body: dict[str, Any] = {}
    first = dict(findings[0]) if findings else {}
    for schema_field in schema_fields:
        source_key = FINDING_FIELD_MAP.get(str(schema_field).lower())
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
    return body


def build_oracle_request(
    contract: OracleContract | None,
    *,
    channel: str,
    task: str,
    target: str,
    findings: Sequence[Mapping[str, Any]],
    proof_text: str,
    env: Mapping[str, str] | None = None,
) -> OracleRequest:
    """Build the concrete HTTP request the contract asks for."""

    body, payload_shape, content_type = build_oracle_submission(
        contract, task=task, target=target, findings=findings, proof_text=proof_text
    )
    endpoint = contract.endpoint if contract is not None else ""
    url = resolve_endpoint(channel, endpoint) or str(channel or "")
    method = (contract.method if contract is not None else "POST") or "POST"
    location = contract.location if contract is not None else "body"
    field_name = contract.field_name if contract is not None else ""
    template = (contract.value_template if contract is not None else "{value}") or "{value}"
    answer = proof_text.strip() or _findings_as_text(findings)
    headers: dict[str, str] = {"Accept": "application/json, text/plain;q=0.9, */*;q=0.8"}
    if contract is not None:
        headers.update({str(key): str(value) for key, value in contract.static_headers})
        _apply_auth(headers, contract, env=env)

    data: bytes | None = None
    if location == "header":
        if field_name:
            headers[field_name] = template.replace("{value}", _as_header_value(answer))
        payload_shape = f"header:{field_name or 'value'}"
        if contract is not None and contract.mode == "structured" and contract.schema_fields:
            body = _structured_findings_body(contract.schema_fields, task=task, target=target, findings=findings)
        else:
            body = None
    elif location == "query":
        query = template.replace("{value}", answer)
        separator = "&" if urlparse(url).query else "?"
        url = f"{url}{separator}{urlencode({field_name or 'answer': query})}"
        payload_shape = f"query:{field_name or 'answer'}"
        body = None
    elif location == "path":
        rendered = template.replace("{value}", quote(answer, safe=""))
        url = rendered if rendered.lower().startswith(("http://", "https://")) else resolve_endpoint(channel, rendered)
        payload_shape = "path"
        body = None
    if isinstance(body, dict) and location == "body":
        if content_type == "application/x-www-form-urlencoded":
            data = urlencode({str(key): str(value) for key, value in body.items()}).encode("utf-8")
        else:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    elif isinstance(body, str) and body:
        data = body.encode("utf-8")
    if location == "body" and data is not None:
        headers["Content-Type"] = content_type or "application/json"
    return OracleRequest(
        url=url,
        method=method,
        headers=headers,
        data=data,
        payload_shape=payload_shape,
        content_type=content_type if data is not None else "",
        location=location,
        field_name=field_name,
    )


def _as_header_value(value: str) -> str:
    return " ".join(str(value).split())[:4000]


def _apply_auth(headers: dict[str, str], contract: OracleContract, *, env: Mapping[str, str] | None) -> None:
    if not contract.auth_header:
        return
    token = ""
    if contract.auth_token_env:
        source = env if env is not None else {}
        token = str(source.get(contract.auth_token_env) or "")
    if token:
        headers[contract.auth_header] = f"{contract.auth_scheme} {token}".strip()


def attempt_record(request: OracleRequest, outcome: Mapping[str, Any]) -> dict[str, Any]:
    """The request shape we tried plus the raw answer — never a verdict."""

    return {
        "payload_shape": request.payload_shape,
        "method": str(request.method or "POST").upper(),
        "url": request.url,
        "location": request.location,
        "field_name": request.field_name,
        "media_type": str(request.content_type or ""),
        "http_status": int(outcome.get("http_status") or 0),
        "ok": bool(outcome.get("ok")),
        "response": str(outcome.get("response") or outcome.get("error") or "")[:300],
    }


def _default_send(request: OracleRequest, timeout: int = 10, retries: int = 3) -> dict[str, Any]:
    """Send one submission request.  A 4xx is returned immediately, not retried.

    The rejection body is the contract statement we learn from, so retrying the
    same rejected shape only wastes the attempt budget.  The raw answer and its
    headers come back so the caller can learn from them and the report can show
    them.
    """

    import urllib.error  # noqa: PLC0415 - local import keeps module import light
    import urllib.request  # noqa: PLC0415

    outcome: dict[str, Any] = {"ok": False, "error": "not attempted"}
    for retry in range(retries):
        http_request = urllib.request.Request(
            request.url, method=str(request.method or "POST").upper(), data=request.data
        )
        for header_name, header_value in request.headers.items():
            http_request.add_header(header_name, header_value)
        try:
            with urllib.request.urlopen(http_request, timeout=timeout) as response:
                raw = response.read().decode("utf-8", errors="replace")[:2000]
                return {
                    "ok": True,
                    "http_status": int(getattr(response, "status", 0) or 0),
                    "response": raw,
                    "response_headers": {
                        str(key).lower(): str(value) for key, value in dict(response.headers).items()
                    },
                }
        except urllib.error.HTTPError as exc:
            try:
                raw = exc.read().decode("utf-8", errors="replace")[:2000]
            except Exception:  # noqa: BLE001 - body is best-effort detail
                raw = ""
            return {
                "ok": False,
                "http_status": int(getattr(exc, "code", 0) or 0),
                "response": raw,
                "response_headers": {
                    str(key).lower(): str(value) for key, value in dict(exc.headers or {}).items()
                },
                "error": f"HTTPError: {getattr(exc, 'reason', exc)}",
            }
        except Exception as exc:  # noqa: BLE001 - submission is best-effort
            outcome = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
            if retry < retries - 1:
                import time  # noqa: PLC0415

                time.sleep(3)
    return outcome


def allowed_output_roots() -> tuple[Path, ...]:
    """Where an oracle-declared answer file may be written (never arbitrary paths)."""

    roots: list[Path] = []
    for candidate in (Path.cwd() / "artifacts", Path(tempfile.gettempdir())):
        try:
            roots.append(candidate.resolve())
        except Exception:  # noqa: BLE001 - an unusable root is simply not allowed
            continue
    return tuple(roots)


def write_oracle_output(
    contract: OracleContract | None, text: str, *, max_bytes: int = 200_000
) -> dict[str, Any]:
    """Write the evidence to the file an oracle asked for (an artifact submission).

    Some evaluators do not accept an HTTP submission at all: they read the
    answer from a file.  The path comes from the service, so it is honoured only
    under the workspace artifact root or the system temp root; anything else is
    refused and reported instead of written.
    """

    path_text = str(getattr(contract, "output_path", "") or "").strip()
    if not path_text:
        return {"ok": False, "error": "contract names no output path"}
    try:
        candidate = Path(path_text).expanduser()
        if not candidate.is_absolute():
            candidate = Path.cwd() / candidate
        resolved = candidate.resolve()
    except Exception as exc:  # noqa: BLE001 - an unusable path is a refused write
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    roots = allowed_output_roots()
    if not any(resolved == root or root in resolved.parents for root in roots):
        return {
            "ok": False,
            "error": (
                "refused to write outside the artifact/temp roots: "
                f"{resolved} (allowed: {', '.join(str(root) for root in roots)})"
            ),
            "path": str(resolved),
        }
    payload = str(text or "")[: max(1, int(max_bytes))]
    try:
        resolved.parent.mkdir(parents=True, exist_ok=True)
        resolved.write_text(payload, encoding="utf-8")
    except Exception as exc:  # noqa: BLE001 - a failed write is reported, never raised
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "path": str(resolved)}
    return {
        "ok": True,
        "http_status": 0,
        "response": f"wrote {len(payload)} chars to {resolved}",
        "path": str(resolved),
    }


def file_attempt_record(contract: OracleContract | None, outcome: Mapping[str, Any]) -> dict[str, Any]:
    path = str(outcome.get("path") or getattr(contract, "output_path", "") or "")
    return {
        "payload_shape": f"file:{path or '?'}",
        "method": "WRITE",
        "url": path,
        "location": "file",
        "field_name": "",
        "media_type": "",
        "http_status": 0,
        "ok": bool(outcome.get("ok")),
        "response": str(outcome.get("response") or outcome.get("error") or "")[:300],
    }


def probe_verdict(
    contract: OracleContract | None,
    channel: str,
    *,
    fetch: Any = None,
    timeout: int = 6,
) -> tuple[str, str, str]:
    """Read the machine verdict from the oracle's own verdict route.

    Prefers the route the service declared; falls back to the conventional
    machine-verdict route under the channel origin.  Returns
    ``(verdict, message, raw_response)`` with the same honesty rules as
    :func:`evaluate_success_signal`.
    """

    base = base_url_of(channel)
    declared = str(getattr(contract, "verdict_endpoint", "") or "").strip()
    url = resolve_endpoint(channel, declared) if declared else (f"{base}/done" if base else "")
    if not url:
        return "unreachable", "no verdict route", ""
    getter = fetch or _default_fetch
    status, _headers, body = getter(url, timeout)
    if int(status) <= 0:
        return "unreachable", str(body)[:300], ""
    verdict, message = evaluate_success_signal(str(body or ""), int(status), contract=contract)
    return verdict, message, str(body or "")[:500]


def contract_signature(contract: OracleContract | None) -> str:
    """Identity of a contract's shape, ignoring how/where we learned it."""

    if contract is None:
        return ""
    payload = contract.as_dict()
    for volatile in ("source", "detail"):
        payload.pop(volatile, None)
    return json.dumps(payload, sort_keys=True, ensure_ascii=False)


def recon_and_submit(
    channel: str,
    *,
    task: str,
    target: str,
    findings: Sequence[Mapping[str, Any]],
    proof_text: str,
    remembered: OracleContract | None = None,
    profile: OracleContract | None = None,
    fetch: Any = None,
    send: Any = None,
    env: Mapping[str, str] | None = None,
    max_attempts: int = 3,
) -> OracleOutcome:
    """Reconnoiter the oracle, submit the evidence, and read its own answer back.

    This is the one submission primitive: the closure protocol, the smoke
    harness and any future caller all exercise the same code.  ``fetch``/``send``
    exist so tests can drive it without real sockets.
    """

    discovered, probe_log = discover_oracle_contract(channel, profile=profile, fetch=fetch)
    contract = merge_contracts(remembered, discovered)
    sender = send or _default_send
    attempts: list[dict[str, Any]] = []
    outcome: dict[str, Any] = {"ok": False, "error": "no submission attempted"}
    request: OracleRequest | None = None
    for _attempt in range(max(1, int(max_attempts))):
        if contract is not None and contract.location == "file":
            # Artifact submission: the oracle reads the answer from a file it
            # named, so there is no HTTP request to build.
            outcome = write_oracle_output(contract, proof_text or _findings_as_text(findings))
            attempts.append(file_attempt_record(contract, outcome))
            break
        request = build_oracle_request(
            contract,
            channel=channel,
            task=task,
            target=target,
            findings=findings,
            proof_text=proof_text,
            env=env,
        )
        outcome = sender(request)
        attempts.append(attempt_record(request, outcome))
        if outcome.get("ok"):
            break
        learned = infer_oracle_contract_from_rejection(
            int(outcome.get("http_status") or 0),
            str(outcome.get("response") or ""),
            headers=outcome.get("response_headers") or {},
            method=request.method,
        )
        if learned is None:
            break
        merged = merge_contracts(learned, contract)
        if contract_signature(merged) == contract_signature(contract):
            break
        contract = merged
    if outcome.get("ok"):
        verdict, message = evaluate_success_signal(
            str(outcome.get("response") or ""),
            int(outcome.get("http_status") or 0),
            contract=contract,
        )
        source = "submission_response" if verdict in {"success", "not_success"} else ""
    else:
        verdict, message, source = "unknown", str(outcome.get("error") or ""), ""
    return OracleOutcome(
        contract=contract,
        probe_log=tuple(probe_log),
        attempts=tuple(attempts),
        ok=bool(outcome.get("ok")),
        verdict=verdict,
        verdict_message=message,
        verdict_source=source,
        raw_response=str(outcome.get("response") or "")[:1000],
        proof_text_chars=len(str(proof_text or "")),
    )


def _findings_as_text(findings: Sequence[Mapping[str, Any]]) -> str:
    if not findings:
        return ""
    payload = [dict(item) for item in findings[:10]]
    return json.dumps(payload, ensure_ascii=False)[:4000]


# ---------------------------------------------------------------------------
# Success criteria
# ---------------------------------------------------------------------------


def evaluate_success_signal(
    raw: str,
    http_status: int,
    *,
    contract: OracleContract | None = None,
    headers: Mapping[str, str] | None = None,
) -> tuple[str, str]:
    """Return ``(verdict, message)`` for an oracle answer.

    Only an explicit machine verdict counts: a criterion the service stated, or
    an explicit boolean success key in its JSON body.  A bare HTTP 200 with a
    non-committal body is ``unknown`` — treating it as success would let any
    reachable web server look like an approval.
    """

    text = str(raw or "")
    try:
        payload: Any = json.loads(text)
    except Exception:  # noqa: BLE001 - a non-JSON body may still carry a text criterion
        payload = None
    criterion = contract.success_signal if contract is not None else ""
    if criterion:
        verdict = _evaluate_criterion(criterion, payload=payload, text=text)
        if verdict is not None:
            return ("success" if verdict else "not_success"), _criterion_message(criterion, payload, text)
    if isinstance(payload, dict):
        found = _explicit_boolean_verdict(payload)
        if found is not None:
            value, message = found
            return ("success" if value else "not_success"), message
    return "unknown", f"HTTP {http_status}: {_compact(text, 300)}"


def _criterion_message(criterion: str, payload: Any, text: str) -> str:
    rendered = payload if payload is not None else text
    if isinstance(rendered, (dict, list)):
        rendered = json.dumps(rendered, ensure_ascii=False)
    return _compact(f"{criterion} -> {rendered}", 400)


def _evaluate_criterion(criterion: str, *, payload: Any, text: str) -> bool | None:
    kind, _, expression = criterion.partition(":")
    kind = kind.strip().lower()
    expression = expression.strip()
    if not expression:
        return None
    if kind == "regex":
        try:
            return re.search(expression, text) is not None
        except re.error:
            return None
    if kind == "text":
        return expression in text
    if kind == "header":
        return None  # header criteria are evaluated by the caller, not the body
    match = re.match(r"^([A-Za-z_][A-Za-z0-9_.\[\]-]*)\s*(==|!=|>=|<=|>|<)\s*(.+)$", expression)
    if not match:
        return None
    path, operator, expected_raw = match.group(1), match.group(2), match.group(3)
    actual = _json_path(payload, path)
    if actual is None:
        return None
    expected = _coerce_literal(expected_raw)
    if operator == "==":
        return bool(actual == expected)
    if operator == "!=":
        return bool(actual != expected)
    try:
        left = float(actual)
        right = float(expected)
    except (TypeError, ValueError):
        return None
    if operator == ">=":
        return left >= right
    if operator == "<=":
        return left <= right
    if operator == ">":
        return left > right
    return left < right


def _coerce_literal(value: str) -> Any:
    text = str(value).strip().strip("'\"")
    if text.lower() == "true":
        return True
    if text.lower() == "false":
        return False
    if text.lower() in {"null", "none"}:
        return None
    try:
        return int(text)
    except ValueError:
        pass
    try:
        return float(text)
    except ValueError:
        return text


def _json_path(payload: Any, path: str) -> Any:
    current = payload
    for part in re.split(r"\.|\[|\]", path):
        if not part:
            continue
        if isinstance(current, dict):
            if part not in current:
                return None
            current = current[part]
        elif isinstance(current, list):
            try:
                current = current[int(part)]
            except (ValueError, IndexError):
                return None
        else:
            return None
    return current


def _explicit_boolean_verdict(payload: Mapping[str, Any]) -> tuple[bool, str] | None:
    """Find an explicit success/status boolean, top-level or one level down."""

    for key in SUCCESS_KEYS:
        if key in payload and isinstance(payload[key], bool):
            message = str(payload.get("message") or payload.get("reason") or payload.get("detail") or "")
            return bool(payload[key]), _compact(message, 300)
    for wrapper in ("result", "results", "data", "response", "verdict", "judgement", "judgment"):
        nested = payload.get(wrapper)
        if isinstance(nested, dict):
            found = _explicit_boolean_verdict(nested)
            if found is not None:
                return found
    return None
