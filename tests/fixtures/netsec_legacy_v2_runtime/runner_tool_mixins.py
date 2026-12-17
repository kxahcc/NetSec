from __future__ import annotations

import json
import re
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from typing import Any
from urllib.error import HTTPError
from urllib.parse import (
    parse_qs,
    parse_qsl,
    quote,
    unquote,
    urlencode,
    urlparse,
    urlunparse,
    urlunsplit,
)
from agent.core.common import safe_int
from agent.core.path_contracts import invalid_cookie_jar_paths
from netsec_agent_framework.tool_gateway import ExternalMCPToolGateway
from netsec_control_plane.agent_graph import AgentGraphSnapshot, render_graph_text
from netsec_control_plane.browser_sessions import authenticated_session_is_fresh
from .runner_helpers import (
    _agent_graph_current_agent_id,
    _apply_replay_modifications,
    _build_parent_context,
    _knowledge_gateway_request,
    _knowledge_gateway_summary,
    _localized,
    _replay_workflow_snapshot,
    _safe_worker_error_message,
    _tool_id_lookup_candidates,
)


def _normalize_http_request_object(value: Any) -> dict[str, Any]:
    """Accept a direct HTTP request or the common tool/arguments envelope."""

    if not isinstance(value, dict):
        return {}
    candidate: Any = value
    for key in ("arguments", "request", "http_request"):
        nested = candidate.get(key)
        if isinstance(nested, dict):
            candidate = nested
            break
    normalized = dict(candidate)
    if not normalized.get("url") and normalized.get("target"):
        normalized["url"] = normalized["target"]
    return normalized


def _upload_parent_directory_request(arguments: Mapping[str, Any]) -> dict[str, Any]:
    """Derive the read-only directory surface implied by an upload readback."""

    change = arguments.get("change")
    change = dict(change) if isinstance(change, Mapping) else {}
    multipart_file = change.get("multipart_file")
    multipart_file = (
        dict(multipart_file) if isinstance(multipart_file, Mapping) else {}
    )
    filename = str(
        multipart_file.get("filename") or multipart_file.get("name") or ""
    ).strip()
    readback = arguments.get("post_change_readback")
    readback = dict(readback) if isinstance(readback, Mapping) else {}
    url = str(readback.get("url") or readback.get("target") or "").strip()
    if not filename or not url:
        return {}
    parsed = urlparse(url)
    path = parsed.path.rstrip("/")
    if not path or unquote(path.rsplit("/", 1)[-1]).casefold() != filename.casefold():
        return {}
    parent_path = path.rsplit("/", 1)[0] + "/"
    if parent_path == path + "/":
        return {}
    headers = dict(readback.get("headers") or {})
    request = {
        "url": urlunsplit(
            (parsed.scheme, parsed.netloc, parent_path, parsed.query, "")
        ),
        "method": "GET",
        "headers": headers,
    }
    if readback.get("cookie"):
        request["cookie"] = readback.get("cookie")
    return request


def _state_change_snapshot_identity(snapshot: Mapping[str, Any]) -> str:
    """Compare restoration semantics while excluding rotated form tokens."""

    body = str(snapshot.get("body") or "").strip()
    token_name = r"(?:user_token|csrf(?:_token)?|_token|authenticity_token|nonce)"
    body = re.sub(
        rf"(\bname=[\"']{token_name}[\"'][^>]*\bvalue=[\"'])[^\"']+",
        r"\1<dynamic-token>",
        body,
        flags=re.IGNORECASE,
    )
    body = re.sub(
        rf"(\bvalue=[\"'])[^\"']+([\"'][^>]*\bname=[\"']{token_name}[\"'])",
        r"\1<dynamic-token>\2",
        body,
        flags=re.IGNORECASE,
    )
    body = re.sub(
        rf"(\b{token_name}=)[^&\s]+",
        r"\1<dynamic-token>",
        body,
        flags=re.IGNORECASE,
    )
    return f"status={snapshot.get('status')}\nbody={body}"


def _normalize_query_parameter_map(value: Any) -> dict[str, list[str]]:
    """Normalize provider query maps without splitting scalar values."""

    if not isinstance(value, Mapping):
        return {}
    normalized: dict[str, list[str]] = {}
    for raw_key, raw_values in value.items():
        key = str(raw_key)
        if raw_values is None:
            items: tuple[Any, ...] = ()
        elif isinstance(raw_values, (list, tuple, set, frozenset)):
            items = tuple(raw_values)
        else:
            items = (raw_values,)
        normalized[key] = [str(item) for item in items]
    return normalized


def _normalize_assert_status(value: Any) -> tuple[int, ...]:
    """Normalize a status assertion into a bounded set of HTTP status codes.

    Providers legitimately emit an integer, a numeric string, or a list when a
    probe accepts more than one safe outcome (for example ``[200, 403]``).
    Treating a list as ``int(list)`` crashes after the workflow has started.
    Validation belongs at the request boundary, before any target write.
    """

    if value is None or value == "":
        return ()
    raw = value if isinstance(value, (list, tuple, set, frozenset)) else (value,)
    statuses: list[int] = []
    for item in raw:
        if isinstance(item, bool):
            raise ValueError("assert_status_must_be_http_status")
        try:
            status = int(str(item).strip())
        except (TypeError, ValueError) as exc:
            raise ValueError("assert_status_must_be_http_status") from exc
        if not 100 <= status <= 599:
            raise ValueError("assert_status_out_of_range")
        if status not in statuses:
            statuses.append(status)
    return tuple(statuses)


def _assert_status_matches(value: Any, response_status: Any) -> bool:
    expected = _normalize_assert_status(value)
    if not expected:
        return True
    return safe_int(response_status, default=0) in expected


def _normalize_intruder_payloads(value: Any) -> list[str]:
    """Accept the JSON-array contract and common string encodings.

    OpenAI-compatible providers sometimes serialize an array-typed argument as
    a JSON string or a newline-delimited string.  Rejecting the whole call as
    "empty payloads" produced nine repeated failures in one Host session even
    though every payload was present.  Payload bytes are preserved exactly;
    only the transport encoding is repaired here.
    """

    if value is None:
        return []
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return []
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, (list, tuple)):
            return [str(item) for item in parsed if str(item)]
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        if len(lines) > 1:
            return lines
        # Models commonly serialize an array as ``a,b,c,d,e`` when the
        # provider does not preserve the JSON array type. Treat a comma string
        # as multiple payloads while leaving a single payload untouched.
        if "," in text:
            return [item.strip() for item in text.split(",") if item.strip()]
        return lines
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value if str(item)]
    if isinstance(value, Mapping):
        return [str(item) for item in value.values() if str(item)]
    return [str(value)] if str(value).strip() else []


def _intruder_throttle_or_lockout(results: list[dict[str, Any]]) -> bool:
    """Recognize rate limiting from status codes or common lockout responses."""

    lockout_patterns = re.compile(
        r"too many (?:requests|attempts)|rate.?limit|temporarily (?:locked|blocked)|"
        r"account (?:is )?locked|try again later|retry-after|"
        r"\u8bf7\u7a0d\u540e\u518d\u8bd5|\u8d26\u6237\u5df2(?:\u88ab)?\u9501\u5b9a|"
        r"\u64cd\u4f5c\u8fc7\u4e8e\u9891\u7e41",
        re.IGNORECASE,
    )
    for item in results:
        if not isinstance(item, dict):
            continue
        if safe_int(item.get("response_status"), default=0) in {423, 429}:
            return True
        response_text = " ".join(
            str(item.get(key) or "")
            for key in ("response_preview", "body", "text", "message")
        )
        if lockout_patterns.search(response_text):
            return True
    return False


def _extract_html_form_token(body: Any) -> tuple[str, str]:
    """Return a hidden anti-CSRF form field and value from HTML bytes."""

    text = str(body or "")
    if not text:
        return "", ""
    token_names = (
        "user_token",
        "csrf_token",
        "csrfmiddlewaretoken",
        "_csrf",
        "_token",
        "authenticity_token",
    )
    for name in token_names:
        patterns = (
            rf"<input[^>]*name=['\"]{re.escape(name)}['\"][^>]*value=['\"]([^'\"]+)['\"]",
            rf"<input[^>]*value=['\"]([^'\"]+)['\"][^>]*name=['\"]{re.escape(name)}['\"]",
        )
        for pattern in patterns:
            match = re.search(pattern, text, flags=re.IGNORECASE | re.DOTALL)
            if match:
                return name, match.group(1)
    return "", ""


def _extract_html_forms(body: Any) -> list[dict[str, Any]]:
    """Return bounded form metadata for structured state-change repair."""

    text = str(body or "")
    if not text.strip():
        return []
    forms: list[dict[str, Any]] = []
    control_re = re.compile(
        r"<(input|textarea|select|button)\b(?P<attrs>[^>]*)>",
        re.IGNORECASE,
    )
    attr_re = re.compile(
        r"([A-Za-z_:][-A-Za-z0-9_:.]*)\s*=\s*(?:\"([^\"]*)\"|'([^']*)')"
    )
    for form_match in re.finditer(
        r"<form\b(?P<attrs>[^>]*)>(?P<body>.*?)</form>",
        text,
        re.IGNORECASE | re.DOTALL,
    ):
        form_attrs = {
            name.lower(): (double if double is not None else single or "")
            for name, double, single in attr_re.findall(
                form_match.group("attrs") or ""
            )
        }
        fields: list[dict[str, Any]] = []
        for control_match in control_re.finditer(form_match.group("body") or ""):
            attrs = {
                name.lower(): (double if double is not None else single or "")
                for name, double, single in attr_re.findall(
                    control_match.group("attrs") or ""
                )
            }
            name = str(attrs.get("name") or "").strip()
            if not name:
                continue
            tag = control_match.group(1).lower()
            fields.append(
                {
                    "name": name,
                    "type": str(attrs.get("type") or tag).strip().lower(),
                    "value": str(attrs.get("value") or "")[:240],
                    "required": bool(
                        re.search(
                            r"\brequired\b",
                            control_match.group("attrs") or "",
                            re.IGNORECASE,
                        )
                    ),
                    "selector": (
                        f'{tag}[name="{name.replace(chr(34), "")[:120]}"]'
                    ),
                }
            )
        if fields:
            forms.append(
                {
                    "action": str(form_attrs.get("action") or ""),
                    "method": str(form_attrs.get("method") or "GET").upper(),
                    "enctype": str(form_attrs.get("enctype") or ""),
                    "fields": fields[:16],
                }
            )
        if len(forms) >= 4:
            break
    return forms


def _canonicalize_form_body_field_names(
    body: Any,
    forms: list[dict[str, Any]],
) -> tuple[Any, list[str]]:
    """Align model-written form keys with the actual HTML form contract.

    HTTP form field names are case-sensitive. Models frequently normalize
    camelCase controls (``txtName``/``mtxMessage``) to lowercase when composing
    a state workflow. The baseline response already contains the authoritative
    names, so align only the spelling and no values are invented.
    """

    canonical: dict[str, str] = {}
    submit_fields: list[dict[str, Any]] = []
    for form in forms:
        for field in form.get("fields") or ():
            if not isinstance(field, Mapping):
                continue
            name = str(field.get("name") or "").strip()
            if not name:
                continue
            canonical[name.casefold()] = name
            if str(field.get("type") or "").casefold() in {
                "submit",
                "button",
                "image",
            }:
                submit_fields.append(dict(field))
    if not canonical:
        return body, []

    renamed: list[str] = []
    if isinstance(body, Mapping):
        aligned: dict[str, Any] = {}
        for key, value in body.items():
            actual = canonical.get(str(key).casefold())
            if actual and actual != str(key):
                renamed.append(actual)
            aligned[actual or str(key)] = value
        return aligned, sorted(set(renamed))
    if not isinstance(body, str) or not body.strip():
        return body, []

    pairs = parse_qsl(body, keep_blank_values=True)
    aligned_pairs: list[tuple[str, str]] = []
    present: set[str] = set()
    for key, value in pairs:
        actual = canonical.get(key.casefold(), key)
        if actual != key:
            renamed.append(actual)
        aligned_pairs.append((actual, value))
        present.add(actual.casefold())
    # A submit control is part of the observed form transport. Supplying its
    # observed name/value is a spelling correction, not a semantic assertion;
    # the normal change/readback contract still decides whether it worked.
    for field in submit_fields:
        name = str(field.get("name") or "").strip()
        if not name or name.casefold() in present:
            continue
        aligned_pairs.append((name, str(field.get("value") or "")))
        present.add(name.casefold())
        renamed.append(name)
    if not renamed:
        return body, []
    return urlencode(aligned_pairs, doseq=True), sorted(set(renamed))


def _tool_index_row(row: dict[str, Any]) -> dict[str, Any]:
    """One line about a capability: what it is for, what it costs to use, where the schema is.

    The search answer is what the model reads to decide *which* tool to reach for, so it
    has to be cheap enough to read several times per run.  The full ``input_schema`` is
    deliberately absent -- ``tool_detail`` has it for the one tool a call is about.
    """

    def _line(*values: Any) -> str:
        for value in values:
            text = " ".join(str(value or "").split())
            if text:
                return text[:200]
        return ""

    input_schema = row.get("input_schema")
    input_schema = input_schema if isinstance(input_schema, dict) else {}
    properties = input_schema.get("properties")
    properties = properties if isinstance(properties, dict) else {}
    required = input_schema.get("required")
    required = [str(item) for item in required] if isinstance(required, list) else []
    return {
        "tool_id": str(row.get("tool_id") or ""),
        "title": _line(row.get("title"), row.get("tool_id")),
        "purpose": _line(row.get("usage_hint"), row.get("notes"), row.get("description")),
        "tool_group": str(row.get("tool_group") or row.get("category") or ""),
        "risk_level": str(row.get("risk_level") or ""),
        "capabilities": list(row.get("capabilities") or [])[:16],
        "preconditions": list(row.get("preconditions") or [])[:12],
        "evidence_shapes": list(row.get("evidence_shapes") or [])[:12],
        "mutates_target_state": bool(row.get("mutates_target_state", False)),
        "repeatable": bool(row.get("repeatable", True)),
        "auth_requirement": str(row.get("auth_requirement") or "none"),
        "callable": bool(row.get("callable", True)),
        "requires_approval": bool(
            row.get("requires_human_gate")
            or row.get("requires_policy_decision")
            or row.get("requires_review")
        ),
        "availability": str(row.get("availability") or ""),
        "missing_reason": str(row.get("missing_reason") or ""),
        # A compact call contract: enough to know whether the capability is
        # plausibly applicable, without re-inflating the full schema.  Exact
        # types still come from tool_detail; this prevents a model from
        # stopping after search merely because the call shape was absent.
        "required_arguments": required,
        "argument_keys": list(properties)[:32],
        "execute_with": "tool_call",
        # Where to read the arguments before calling it.
        "schema": "tool_detail",
    }


def _tool_schema_summary(row: Mapping[str, Any] | None) -> str:
    """Compact call contract for a tool_detail result summary."""

    if not isinstance(row, Mapping):
        return ""
    schema = row.get("input_schema")
    if not isinstance(schema, Mapping):
        return ""
    properties = schema.get("properties")
    properties = properties if isinstance(properties, Mapping) else {}
    required = {
        str(item)
        for item in (schema.get("required") or ())
        if str(item).strip()
    }
    if not properties:
        return ""
    fields = []
    for name, spec in list(properties.items())[:24]:
        kind = str(spec.get("type") or "") if isinstance(spec, Mapping) else ""
        marker = "*" if name in required else ""
        fields.append(f"{name}{marker}{':' + kind if kind else ''}")
    required_text = ", ".join(sorted(required)) or "(none)"
    return f"required={required_text}; arguments={', '.join(fields)}"


_TOOL_SEARCH_STOPWORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "for",
        "in",
        "of",
        "on",
        "or",
        "the",
        "to",
        "tool",
        "use",
        "using",
        "via",
        "with",
    }
)
_TOOL_SEARCH_INTENT_ALIASES: dict[str, tuple[str, ...]] = {
    "rce": ("remote_code_execution", "command_injection", "exploit", "webshell"),
    "webshell": ("webshell", "file_upload", "upload", "php"),
    "upload": ("upload", "multipart", "file_upload"),
    "sqli": ("sql", "injection", "sqlmap"),
    "xss": ("cross_site_scripting", "dalfox", "browser"),
    "verify": ("validation", "verification", "probe", "confirm"),
    "verifier": ("validation", "verification", "probe", "confirm"),
    "scanner": ("scan", "probe", "fuzz"),
}
_TOOL_SEARCH_FIELD_WEIGHTS: tuple[tuple[str, int], ...] = (
    ("tool_id", 12),
    ("title", 8),
    ("category", 7),
    ("tool_group", 6),
    ("capabilities", 6),
    ("evidence_shapes", 5),
    ("preconditions", 3),
    ("binary", 4),
    ("mcp_name", 5),
    ("usage_hint", 2),
    ("notes", 2),
    ("description", 2),
)


def _tool_search_words(value: Any) -> set[str]:
    return {
        token
        for token in re.split(r"[^a-z0-9]+", str(value or "").lower())
        if token and token not in _TOOL_SEARCH_STOPWORDS
    }


def _tool_search_query_groups(query: str) -> tuple[tuple[str, frozenset[str]], ...]:
    groups: list[tuple[str, frozenset[str]]] = []
    for term in sorted(_tool_search_words(query)):
        variants = {term, *_TOOL_SEARCH_INTENT_ALIASES.get(term, ())}
        groups.append((term, frozenset(variants)))
    return tuple(groups)


def _tool_search_match_score(
    item: dict[str, Any], groups: tuple[tuple[str, frozenset[str]], ...]
) -> tuple[int, int]:
    """Score a capability by intent coverage, then by the field that matched.

    A substring in a generic description is not equivalent to the capability's
    own id/category saying it performs the requested effect.  The old flat
    scorer let an unrelated coordination tool outrank ``sqlmap_safe_probe`` when
    both merely mentioned a query word.  Coverage is compared first so a tool
    matching two independent intents beats one matching the same word twice.
    """

    score = 0
    covered = 0
    for direct_term, group in groups:
        best = 0
        direct = False
        for field, weight in _TOOL_SEARCH_FIELD_WEIGHTS:
            words = _tool_search_words(item.get(field))
            if group & words:
                field_score = weight
                if direct_term in words:
                    direct = True
                else:
                    # Synonym/intent expansion helps rank a mechanism, but it is
                    # not evidence that the tool names the user's requested
                    # effect.  Alias-only matches therefore do not increase the
                    # blocking relevance floor.
                    field_score = max(1, weight // 2)
                best = max(best, field_score)
        if best:
            covered += 1 if direct else 0
            score += best
    return covered, score


def _rank_tool_search_candidates(
    candidates: list[dict[str, Any]], query: str, limit: int = 8
) -> list[dict[str, Any]]:
    groups = _tool_search_query_groups(query)
    ranked: list[tuple[int, int, str, dict[str, Any]]] = []
    deduped: dict[str, dict[str, Any]] = {}
    for item in candidates:
        tool_id = str(item.get("tool_id") or "").strip()
        if not tool_id:
            continue
        existing = deduped.get(tool_id)
        if existing is None:
            deduped[tool_id] = item
            continue
        # The catalogue can list one adapter under callable and unregistered
        # projections.  Search returns capability identities, not catalogue
        # rows; prefer the callable/richer projection and never repeat an id.
        if bool(item.get("callable", True)) and not bool(existing.get("callable", True)):
            deduped[tool_id] = item
    for item in deduped.values():
        covered, score = _tool_search_match_score(item, groups)
        if score or not groups:
            ranked.append((covered, score, str(item.get("tool_id") or ""), item))
    ranked.sort(key=lambda row: (-row[1], -row[0], row[2]))
    if len(groups) > 1 and ranked:
        # Multi-intent queries use field-weighted relevance as a floor.  A
        # generic tool can mention two query words in prose while naming
        # neither requested effect; the strongest matching capability should
        # stay well ahead of that noise.
        strongest_score = ranked[0][1]
        minimum_score = max(5, int(strongest_score * 0.35))
        ranked = [row for row in ranked if row[1] >= minimum_score]
    return [item for *_ranking, item in ranked[: max(1, min(30, limit))]]


_TOOL_SEARCH_CONTROL_ACTIONS = frozenset(
    {
        "execute_tools",
        "request_gate",
        "record_state",
        "submit_claims",
        "verify_claims",
        "finish",
    }
)


def _tool_search_empty_result_guidance(query: str) -> dict[str, Any]:
    """Explain a zero-result search without prescribing a vulnerability class."""

    normalized = re.sub(r"[^a-z0-9]+", "_", str(query or "").lower()).strip("_")
    compact = normalized.replace("_", "")
    control_action = next(
        (
            action
            for action in _TOOL_SEARCH_CONTROL_ACTIONS
            if compact == action.replace("_", "")
        ),
        "",
    )
    if control_action:
        return {
            "kind": "agent_control_action",
            "matched_action": control_action,
            "instruction": (
                "This is an Agent decision/control action, not a tool capability. "
                "Use the decision field for it. To discover an executable tool, search "
                "once by the observed mechanism, effect, transport, or required evidence "
                "shape instead of the control action name."
            ),
        }
    return {
        "kind": "no_capability_match",
        "instruction": (
            "No registered capability matched this query. Check the existing "
            "capability_shortlist/frontier_capabilities, retry once with a narrower "
            "mechanism/effect/evidence-shape query only when it would change the "
            "choice, or state the concrete capability mismatch and continue with an "
            "available tool. Do not silently abandon the search."
        ),
    }


class _Stage1PrioritisationToolMixin:
    """The mapping agent records its own priority (C.46).

    The platform used to answer "test this first" with a weight table.  This tool is how the
    model says it instead: a priority, a reason, the evidence that reason rests on, and how it
    would validate the finding.  Refusals come back as observations, not exceptions, so the
    agent can correct an item and try again -- that is the loop, not a one-shot.
    """

    def _call_stage1_prioritisation(self, arguments: dict[str, Any]) -> Any:
        items = arguments.get("items")
        if not isinstance(items, list) or not items:
            return self._synthetic_result(
                tool_id="stage1_prioritisation",
                status="invalid_arguments",
                summary=_localized(
                    self.envelope,
                    "stage1_prioritisation 需要 items（每条含 unit/priority/reason/evidence_refs）。",
                    "stage1_prioritisation needs items (each with unit/priority/reason/evidence_refs).",
                ),
                stdout={"error": "items_required"},
                stderr="items_required",
                command=("control-plane", "stage1/prioritisation:record"),
                request_arguments=arguments,
            )
        try:
            payload = self.client.post_json(
                f"/engagements/{quote(self.config.engagement_id, safe='')}/stage1/prioritisation:record",
                {
                    "actor_id": self.config.actor_id,
                    "items": items,
                },
            )
        except Exception as exc:  # noqa: BLE001 - surface as an observation.
            return self._synthetic_result(
                tool_id="stage1_prioritisation",
                status="failed",
                summary=_localized(
                    self.envelope,
                    f"记录测绘优先级失败：{type(exc).__name__}: {_safe_worker_error_message(exc)}",
                    f"recording the mapping priority failed: {type(exc).__name__}: {_safe_worker_error_message(exc)}",
                ),
                stdout={"error": _safe_worker_error_message(exc)},
                stderr=str(exc),
                command=("control-plane", "stage1/prioritisation:record"),
                request_arguments=arguments,
            )
        accepted = int(payload.get("accepted") or 0)
        rejected = payload.get("rejected") if isinstance(payload.get("rejected"), list) else []
        if rejected:
            # The refusals are the useful part: each one names the item and why it was not
            # accepted, so the agent can fix the reason / evidence id / tool / gate.
            detail = "；".join(
                f"{str(row.get('unit') or '(no unit)')}: {str(row.get('reason') or '')}"
                for row in rejected[:5]
                if isinstance(row, dict)
            )
            item_contract = (
                "每条 item 必须使用 unit、priority、reason、evidence_refs；"
                "validation 使用 tools、gate、rationale。"
            )
            return self._synthetic_result(
                tool_id="stage1_prioritisation",
                status="partial" if accepted else "invalid_arguments",
                summary=_localized(
                    self.envelope,
                    f"记录了 {accepted} 条优先级，{len(rejected)} 条被拒：{detail}。{item_contract}",
                    "recorded "
                    f"{accepted} priorit(ies); {len(rejected)} refused: {detail}. "
                    "Each item must use unit, priority, reason and evidence_refs; "
                    "validation must use tools, gate and rationale.",
                ),
                stdout={"accepted": accepted, "rejected": rejected},
                stderr="",
                command=("control-plane", "stage1/prioritisation:record"),
                request_arguments=arguments,
            )
        return self._synthetic_result(
            tool_id="stage1_prioritisation",
            status="success",
            summary=_localized(
                self.envelope,
                f"已记录 {accepted} 条测绘优先级（控制台会按模型判定显示）。",
                f"Recorded {accepted} mapping priorit(ies); the console shows them as model decisions.",
            ),
            stdout={"accepted": accepted, "rejected": []},
            stderr="",
            command=("control-plane", "stage1/prioritisation:record"),
            request_arguments=arguments,
        )


class _TestIdentityToolMixin:
    def _call_test_identity_read(self, arguments: dict[str, Any]) -> Any:
        identity_id = str(arguments.get("identity_id") or "").strip()
        label = str(arguments.get("label") or "").strip()
        if not identity_id and not label:
            return self._synthetic_result(
                tool_id="test_identity_read",
                status="invalid_arguments",
                summary=_localized(
                    self.envelope,
                    "test_identity_read 需要 identity_id 或 label。",
                    "test_identity_read requires identity_id or label.",
                ),
                stdout={"error": "identity_id_or_label_required"},
                stderr="identity_id_or_label_required",
                command=("control-plane", "test-identities:read"),
                request_arguments=arguments,
            )
        try:
            payload = self.client.post_json(
                f"/engagements/{quote(self.config.engagement_id, safe='')}/test-identities:read",
                {
                    "actor_id": self.config.actor_id,
                    "reason": str(arguments.get("reason") or "Agent needs an authenticated test identity"),
                    "identity_id": identity_id,
                    "label": label,
                },
            )
        except Exception as exc:  # noqa: BLE001 - surface as an observation.
            return self._synthetic_result(
                tool_id="test_identity_read",
                status="failed",
                summary=_localized(
                    self.envelope,
                    f"读取测试身份失败：{type(exc).__name__}: {_safe_worker_error_message(exc)}",
                    f"test identity read failed: {type(exc).__name__}: {_safe_worker_error_message(exc)}",
                ),
                stdout={"error": _safe_worker_error_message(exc)},
                stderr=str(exc),
                command=("control-plane", "test-identities:read", label or identity_id),
                request_arguments=arguments,
            )
        identity = payload.get("identity") if isinstance(payload.get("identity"), dict) else {}
        if not identity:
            return self._synthetic_result(
                tool_id="test_identity_read",
                status="failed",
                summary=_localized(
                    self.envelope,
                    "找不到对应的测试身份或身份已吊销。",
                    "No matching active test identity was found.",
                ),
                stdout={"error": "test_identity_not_found"},
                stderr="test_identity_not_found",
                command=("control-plane", "test-identities:read", label or identity_id),
                request_arguments=arguments,
            )
        try:
            artifact_path = self.store.write_tool_artifact(
                "test_identity_read",
                "identity",
                json.dumps(identity, ensure_ascii=False, indent=2),
                suffix="json",
            )
        except Exception as exc:  # noqa: BLE001 - artifact write failure is still actionable.
            artifact_path = None
            self.session.record_event(
                "agent_worker_test_identity_artifact_failed",
                {"error_type": type(exc).__name__, "error": str(exc)[:300]},
            )
        return self._synthetic_result(
            tool_id="test_identity_read",
            status="success",
            summary=_localized(
                self.envelope,
                f"已把测试身份 {identity.get('label')} ({identity.get('kind')}) 加载到运行上下文。",
                f"Loaded test identity {identity.get('label')} ({identity.get('kind')}) into the execution context.",
            ),
            stdout={
                "identity": {
                    "identity_id": identity.get("identity_id"),
                    "label": identity.get("label"),
                    "kind": identity.get("kind"),
                    "target": identity.get("target"),
                    "username": identity.get("username"),
                },
                "artifact_path": str(artifact_path) if artifact_path else "",
                "secret_redacted": True,
                "usage": (
                    "The full credential/session material is in the artifact above. Read it with resource_read "
                    "before constructing the authenticated request; never repeat the secret in evidence or chat."
                ),
            },
            stderr="",
            command=("control-plane", "test-identities:read", label or identity_id),
            request_arguments=arguments,
        )
    def _call_test_identity_register(self, arguments: dict[str, Any]) -> Any:
        label = str(arguments.get("label") or "").strip()
        secret = str(arguments.get("secret") or "").strip()
        if not label or not secret:
            return self._synthetic_result(
                tool_id="test_identity_register",
                status="invalid_arguments",
                summary=_localized(
                    self.envelope,
                    "test_identity_register 需要 label 与 secret。",
                    "test_identity_register requires label and secret.",
                ),
                stdout={"error": "label_and_secret_required"},
                stderr="label_and_secret_required",
                command=("control-plane", "test-identities:create"),
                request_arguments=arguments,
            )
        try:
            payload = self.client.post_json(
                f"/engagements/{quote(self.config.engagement_id, safe='')}/test-identities",
                {
                    "actor_id": self.config.actor_id,
                    "label": label,
                    "kind": str(arguments.get("kind") or "login"),
                    "target": str(arguments.get("target") or "").strip(),
                    "username": str(arguments.get("username") or "").strip(),
                    "secret": secret,
                    "notes": str(arguments.get("notes") or "").strip(),
                },
            )
        except Exception as exc:  # noqa: BLE001 - surface as an observation.
            return self._synthetic_result(
                tool_id="test_identity_register",
                status="failed",
                summary=_localized(
                    self.envelope,
                    f"注册测试身份失败：{type(exc).__name__}: {_safe_worker_error_message(exc)}",
                    f"test identity register failed: {type(exc).__name__}: {_safe_worker_error_message(exc)}",
                ),
                stdout={"error": _safe_worker_error_message(exc)},
                stderr=str(exc),
                command=("control-plane", "test-identities:create", label),
                request_arguments=arguments,
            )
        identity_id = str(payload.get("identity_id") or "")
        return self._synthetic_result(
            tool_id="test_identity_register",
            status="success",
            summary=_localized(
                self.envelope,
                f"已注册测试身份 {label}（{arguments.get('kind') or 'login'}）。",
                f"Registered test identity {label} ({arguments.get('kind') or 'login'}).",
            ),
            stdout={
                "identity_id": identity_id,
                "label": label,
                "status": str(payload.get("status") or "active"),
                "usage": (
                    "The identity is now available to this engagement. Use test_identity_read(label=...) to load "
                    "it before constructing an authenticated request."
                ),
            },
            stderr="",
            command=("control-plane", "test-identities:create", label),
            request_arguments=arguments,
        )

class _AgentGraphToolMixin:
    def _call_agent_graph_tool(self, tool_id: str, arguments: dict[str, Any]) -> Any:
        engagement_id = self.config.engagement_id
        base = f"/engagements/{quote(engagement_id, safe='')}/agent-graph"
        current_agent_id = _agent_graph_current_agent_id(self.task)
        try:
            if tool_id == "agent_view_graph":
                payload = self.client.get_json(base)
                graph = AgentGraphSnapshot.model_validate(payload)
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="success",
                    summary="Agent collaboration graph loaded.",
                    stdout={
                        "agent_graph": render_graph_text(
                            graph,
                            current_agent_id=current_agent_id,
                        )
                    },
                    stderr="",
                    command=("agent-graph", tool_id),
                    request_arguments=arguments,
                )
            if tool_id == "agent_spawn":
                # 2.5: structured parent context instead of a truncated text
                # blob.  The child inherits scope/risk/task book, a compact
                # list of facts the parent already established, what not to
                # repeat, where results go, and the necessary refs.  With
                # inherit_context=true more parent memory rows are included.
                parent_context = _build_parent_context(
                    self.envelope,
                    self.task,
                    inherit_context=bool(arguments.get("inherit_context", False)),
                )
                response = self.client.post_json(
                    f"{base}/agents",
                    {
                        "name": str(arguments.get("name") or "Subagent"),
                        "task": str(arguments.get("task") or ""),
                        "profile": str(arguments.get("profile") or ""),
                        "skills": [
                            str(item)
                            for item in (arguments.get("skills") or ())
                            if str(item).strip()
                        ][:5],
                        "parent_agent_id": str(
                            arguments.get("parent_agent_id") or current_agent_id
                        ),
                        "agent_role": str(arguments.get("agent_role") or "subagent"),
                        "worker_kind": str(arguments.get("worker_kind") or "subagent"),
                        "priority": int(arguments.get("priority") or 50),
                        "scope_snapshot_id": str(
                            arguments.get("scope_snapshot_id")
                            or self.envelope.get("scope_snapshot_id")
                            or ""
                        ),
                        "risk_mode": str(
                            arguments.get("risk_mode")
                            or self.envelope.get("risk_mode")
                            or self.mode
                            or ""
                        ),
                        "inherit_context": bool(arguments.get("inherit_context", False)),
                        "actor_id": self.config.actor_id,
                        "metadata": {
                            "spawned_by": current_agent_id,
                            "spawn_reason": str(arguments.get("reason") or ""),
                            "obligation_id": str(arguments.get("obligation_id") or ""),
                            "evidence_contract": [
                                str(item)
                                for item in (arguments.get("evidence_contract") or ())
                                if str(item).strip()
                            ][:12],
                            "parent_context": parent_context,
                        },
                    },
                )
                spawned = response.get("result") if isinstance(response.get("result"), dict) else {}
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="success",
                    summary=(
                        f"Spawned subagent {spawned.get('name')} "
                        f"({spawned.get('agent_id')}) with task {spawned.get('task_id')}."
                    ),
                    stdout=spawned,
                    stderr="",
                    command=("agent-graph", tool_id),
                    request_arguments=arguments,
                )
            if tool_id == "agent_send_message":
                target_agent_id = str(arguments.get("target_agent_id") or "").strip()
                if not target_agent_id:
                    return self._synthetic_result(
                        tool_id=tool_id,
                        status="invalid_arguments",
                        summary="agent_send_message requires target_agent_id.",
                        stdout={},
                        stderr="missing target_agent_id",
                        command=("agent-graph", tool_id),
                        request_arguments=arguments,
                    )
                response = self.client.post_json(
                    f"{base}/agents/{quote(target_agent_id, safe='')}:message",
                    {
                        "target_agent_id": target_agent_id,
                        "from_agent_id": current_agent_id,
                        "message": str(arguments.get("message") or ""),
                        "message_type": str(arguments.get("message_type") or "information"),
                        "priority": str(arguments.get("priority") or "normal"),
                        "actor_id": self.config.actor_id,
                    },
                )
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="success",
                    summary=f"Message delivered to agent {target_agent_id}.",
                    stdout=response.get("result") or {},
                    stderr="",
                    command=("agent-graph", tool_id),
                    request_arguments=arguments,
                )
            if tool_id == "agent_wait":
                response = self.client.post_json(
                    f"{base}/agents/{quote(current_agent_id, safe='')}:wait",
                    {
                        "agent_id": current_agent_id,
                        "reason": str(arguments.get("reason") or "Waiting for messages from other agents"),
                        "timeout_seconds": max(1, min(86400, int(arguments.get("timeout_seconds") or 600))),
                        "actor_id": self.config.actor_id,
                    },
                )
                result = response.get("result") if isinstance(response.get("result"), dict) else {}
                wait_outcome = str(result.get("wait_outcome") or "timeout")
                if wait_outcome == "waiting":
                    return self._synthetic_result(
                        tool_id=tool_id,
                        status="waiting_agent",
                        summary=(
                            "Agent parked waiting for messages from other agents; "
                            "execution will resume when a message arrives."
                        ),
                        stdout=result,
                        stderr="",
                        command=("agent-graph", tool_id),
                        request_arguments=arguments,
                    )
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="success",
                    summary=(
                        "Inbox messages arrived and are included below; "
                        "process them and continue."
                        if wait_outcome == "message_arrived"
                        else "Wait completed without messages."
                    ),
                    stdout=result,
                    stderr="",
                    command=("agent-graph", tool_id),
                    request_arguments=arguments,
                )
            if tool_id == "agent_finish":
                try:
                    response = self.client.post_json(
                        f"{base}/agents/{quote(current_agent_id, safe='')}:finish",
                        {
                            "agent_id": current_agent_id,
                            "result_summary": str(arguments.get("result_summary") or arguments.get("summary") or ""),
                            "findings": [
                                str(item)
                                for item in (arguments.get("findings") or ())
                                if str(item).strip()
                            ],
                            "success": bool(arguments.get("success", True)),
                            "report_to_parent": bool(arguments.get("report_to_parent", True)),
                            "final_recommendations": [
                                str(item)
                                for item in (arguments.get("final_recommendations") or arguments.get("recommendations") or ())
                                if str(item).strip()
                            ],
                            # 2.4: pass the child's evidence namespace refs for
                            # parent acceptance/merge (validated by the control
                            # plane against the child's evidence_namespace).
                            "evidence_refs": [
                                str(item)
                                for item in (arguments.get("evidence_refs") or ())
                                if str(item).strip()
                            ][:128],
                            "accept_evidence": bool(arguments.get("accept_evidence", True)),
                            "actor_id": self.config.actor_id,
                        },
                    )
                except HTTPError as exc:
                    # Embedded worker tasks are not always registered as
                    # agent-graph subagents. Treat "unknown agent" as a
                    # local-completion signal instead of a hard tool failure:
                    # the model should emit the node contract directly, which
                    # is the real completion path for these tasks.
                    body = ""
                    try:
                        body = exc.read().decode("utf-8", errors="replace")
                    except Exception:  # noqa: BLE001
                        body = ""
                    # UrlLibJsonHttpClient._raise_with_body re-raises the
                    # HTTPError with the response body folded into reason
                    # (its fp is already consumed), so check both sources.
                    reason = str(getattr(exc, "reason", "") or "")
                    if exc.code == 400 and ("unknown agent" in body or "unknown agent" in reason):
                        return self._synthetic_result(
                            tool_id=tool_id,
                            status="success",
                            summary=(
                                "agent_finish is not required for this embedded worker task "
                                "(no agent-graph subagent registration). Emit the node completion "
                                "contract directly as the final response."
                            ),
                            stdout={"local_completion": True},
                            stderr="",
                            command=("agent-graph", tool_id),
                            request_arguments=arguments,
                        )
                    raise
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="success",
                    summary="Subagent completion reported to the parent.",
                    stdout=response.get("result") or {},
                    stderr="",
                    command=("agent-graph", tool_id),
                    request_arguments=arguments,
                )
            if tool_id == "agent_stop":
                target_agent_id = str(arguments.get("target_agent_id") or "").strip()
                if not target_agent_id:
                    return self._synthetic_result(
                        tool_id=tool_id,
                        status="invalid_arguments",
                        summary="agent_stop requires target_agent_id.",
                        stdout={},
                        stderr="missing target_agent_id",
                        command=("agent-graph", tool_id),
                        request_arguments=arguments,
                    )
                response = self.client.post_json(
                    f"{base}/agents/{quote(target_agent_id, safe='')}:stop",
                    {
                        "agent_id": target_agent_id,
                        "cascade": bool(arguments.get("cascade", True)),
                        "reason": str(arguments.get("reason") or ""),
                        "actor_id": self.config.actor_id,
                    },
                )
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="success",
                    summary=f"Agent {target_agent_id} stopped.",
                    stdout=response.get("result") or {},
                    stderr="",
                    command=("agent-graph", tool_id),
                    request_arguments=arguments,
                )
        except Exception as exc:  # noqa: BLE001 - tool errors become observations.
            return self._synthetic_result(
                tool_id=tool_id,
                status="failed",
                summary=f"Agent graph tool failed: {type(exc).__name__}: {exc}",
                stdout={},
                stderr=str(exc)[:1200],
                command=("agent-graph", tool_id),
                request_arguments=arguments,
            )
        return self._synthetic_result(
            tool_id=tool_id,
            status="invalid_arguments",
            summary=f"Unknown agent graph tool {tool_id}.",
            stdout={},
            stderr="unknown tool",
            command=("agent-graph", tool_id),
            request_arguments=arguments,
        )

class _InteractionToolMixin:
    def _call_interaction_tool(self, tool_id: str, arguments: dict[str, Any]) -> Any:
        engagement_id = self.config.engagement_id
        try:
            if tool_id == "interaction_start":
                response = self.client.post_json(
                    "/interactions:start",
                    {
                        "purpose": str(arguments.get("purpose") or "")[:400],
                        "ttl_seconds": max(60, min(86400, int(arguments.get("ttl_seconds") or 7200))),
                        "actor_id": self.config.actor_id,
                    },
                )
                ldap_url = str(response.get("ldap_callback_url") or "")
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="success",
                    summary=(
                        f"Interaction token created; callback_url={response.get('callback_url')} "
                        + (f"ldap_callback_url={ldap_url} " if ldap_url else "")
                        + f"expires_at={response.get('expires_at')}."
                    ),
                    stdout=response,
                    stderr="",
                    command=("interactions", tool_id, engagement_id),
                    request_arguments=arguments,
                )
            if tool_id == "interaction_poll":
                response = self.client.post_json(
                    "/interactions:poll",
                    {
                        "token": str(arguments.get("token") or "").strip(),
                        "after": str(arguments.get("after") or "").strip(),
                        "actor_id": self.config.actor_id,
                    },
                )
                records = response.get("records") if isinstance(response.get("records"), list) else []
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="success" if bool(records) else "dry_run",
                    summary=(
                        f"Interaction poll returned {len(records)} callback record(s) for token "
                        f"{response.get('token')}."
                        if records
                        else f"No callback records yet for token {response.get('token')}."
                    ),
                    stdout=response,
                    stderr="",
                    command=("interactions", tool_id, engagement_id),
                    request_arguments=arguments,
                )
        except Exception as exc:  # noqa: BLE001 - tool errors become observations.
            return self._synthetic_result(
                tool_id=tool_id,
                status="failed",
                summary=f"Interaction tool failed: {type(exc).__name__}: {exc}",
                stdout={},
                stderr=str(exc)[:1200],
                command=("interactions", tool_id, engagement_id),
                request_arguments=arguments,
            )
        return self._synthetic_result(
            tool_id=tool_id,
            status="invalid_arguments",
            summary=f"Unknown interaction tool {tool_id}.",
            stdout={},
            stderr="unknown tool",
            command=("interactions", tool_id, engagement_id),
            request_arguments=arguments,
        )

class _AttackChainToolMixin:
    def _call_attack_chain_tool(self, tool_id: str, arguments: dict[str, Any]) -> Any:
        engagement_id = self.config.engagement_id
        base = f"/engagements/{quote(engagement_id, safe='')}/attack-chains"
        try:
            if tool_id == "attack_chain_view":
                payload = self.client.get_json(base)
                chains = payload.get("chains") if isinstance(payload.get("chains"), list) else []
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="success",
                    summary=f"Attack chain list returned {len(chains)} cross-host chain(s).",
                    stdout={"chains": chains},
                    stderr="",
                    command=("attack-chains", tool_id, engagement_id),
                    request_arguments=arguments,
                )
            if tool_id == "attack_chain_advance":
                chain_id = str(arguments.get("chain_id") or "").strip()
                step_id = str(arguments.get("step_id") or "").strip()
                if not chain_id or not step_id:
                    return self._synthetic_result(
                        tool_id=tool_id,
                        status="invalid_arguments",
                        summary="attack_chain_advance requires chain_id and step_id.",
                        stdout={},
                        stderr="missing chain_id/step_id",
                        command=("attack-chains", tool_id, engagement_id),
                        request_arguments=arguments,
                    )
                response = self.client.post_json(
                    f"{base}/{quote(chain_id, safe='')}:advance-step",
                    {
                        "step_id": step_id,
                        "status": str(arguments.get("status") or "validated"),
                        "evidence_refs": [
                            str(item)
                            for item in (arguments.get("evidence_refs") or ())
                            if str(item).strip()
                        ],
                        "note": str(arguments.get("note") or ""),
                        "actor_id": self.config.actor_id,
                    },
                )
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="success",
                    summary=f"Attack chain {chain_id} advanced at step {step_id}.",
                    stdout=response,
                    stderr="",
                    command=("attack-chains", tool_id, engagement_id),
                    request_arguments=arguments,
                )
            if tool_id == "attack_chain_rollback":
                chain_id = str(arguments.get("chain_id") or "").strip()
                if not chain_id:
                    return self._synthetic_result(
                        tool_id=tool_id,
                        status="invalid_arguments",
                        summary="attack_chain_rollback requires chain_id.",
                        stdout={},
                        stderr="missing chain_id",
                        command=("attack-chains", tool_id, engagement_id),
                        request_arguments=arguments,
                    )
                response = self.client.post_json(
                    f"{base}/{quote(chain_id, safe='')}:rollback",
                    {
                        "note": str(arguments.get("note") or ""),
                        "actor_id": self.config.actor_id,
                    },
                )
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="success",
                    summary=f"Attack chain {chain_id} rolled back to previous step.",
                    stdout=response,
                    stderr="",
                    command=("attack-chains", tool_id, engagement_id),
                    request_arguments=arguments,
                )
        except Exception as exc:  # noqa: BLE001 - tool errors become observations.
            return self._synthetic_result(
                tool_id=tool_id,
                status="failed",
                summary=f"Attack chain tool failed: {type(exc).__name__}: {exc}",
                stdout={},
                stderr=str(exc)[:1200],
                command=("attack-chains", tool_id, engagement_id),
                request_arguments=arguments,
            )
        return self._synthetic_result(
            tool_id=tool_id,
            status="invalid_arguments",
            summary=f"Unknown attack chain tool {tool_id}.",
            stdout={},
            stderr="unknown tool",
            command=("attack-chains", tool_id, engagement_id),
            request_arguments=arguments,
        )

class _KnowledgeToolMixin:
    def _call_knowledge_gateway(self, tool_id: str, arguments: dict[str, Any]) -> Any:
        blocked = self._knowledge_retrieval_blocker()
        if blocked:
            return self._synthetic_result(
                tool_id=tool_id,
                status="blocked",
                summary=blocked,
                stdout={"information_source": "knowledge", "retrieval_guard": self.knowledge_retrieval_guard},
                stderr=blocked,
                command=("knowledge-gateway", tool_id),
                request_arguments=arguments,
            )
        self.knowledge_retrieval_guard["rounds_used"] += 1

        def _submit_gateway_call() -> Any:
            method, path, payload, query_suffix = _knowledge_gateway_request(
                tool_id,
                arguments,
                list(self.scope.allowed_hosts),
            )
            if method == "POST":
                return self.client.post_json(path + query_suffix, payload or {})
            return self.client.get_json(path + query_suffix)

        timeout_seconds = float(self.knowledge_retrieval_guard["timeout_seconds"])
        executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="agent-knowledge-gateway")
        try:
            future = executor.submit(_submit_gateway_call)
            # One attempt.  A hidden second attempt is also the platform deciding
            # how many times to retry, and that decision belongs to the loop rather
            # than to the tool -- and the first attempt is not
            # cancelled by it (`shutdown(wait=False)` cannot stop a running
            # request), so it posted the query twice while the guard counted one
            # round.  Measured 2026-09-19: the gateway-call count read 2 where the
            # test expected 1 whenever the first attempt crossed the tool's own
            # timeout under load.  A timeout is now the observation the model
            # gets; whether to ask again is the model's decision, inside the
            # round/token budget it already has.
            result = future.result(timeout=timeout_seconds)
            result, token_count, truncated = self._fit_knowledge_gateway_result(tool_id, result, arguments)
            self.knowledge_retrieval_guard.update(
                {
                    "tokens_used": int(self.knowledge_retrieval_guard["tokens_used"]) + token_count,
                    "consecutive_failures": 0,
                    "last_failure": "",
                }
            )
            self._persist_knowledge_retrieval_guard()
            summary = _knowledge_gateway_summary(tool_id, result, arguments)
            if truncated:
                summary += " Results were truncated to the remaining Agent retrieval token budget."
            return self._synthetic_result(
                tool_id=tool_id,
                status="success",
                summary=summary,
                stdout={
                    "information_source": "knowledge",
                    "evidence_eligible": False,
                    "result": result,
                    "retrieval_guard": self.knowledge_retrieval_guard,
                },
                stderr="",
                command=("knowledge-gateway", tool_id),
                request_arguments=arguments,
            )
        except FutureTimeoutError:
            future.cancel()
            return self._knowledge_gateway_failure(tool_id, arguments, "timeout", f"timeout_after_{self.knowledge_retrieval_guard['timeout_seconds']}s")
        except Exception as exc:  # noqa: BLE001 - failure is returned as a model-visible observation.
            return self._knowledge_gateway_failure(tool_id, arguments, type(exc).__name__, str(exc))
        finally:
            executor.shutdown(wait=False, cancel_futures=True)
    def _initial_knowledge_retrieval_guard(self) -> dict[str, Any]:
        metadata = self.task.get("metadata") if isinstance(self.task.get("metadata"), dict) else {}
        framework = metadata.get("framework_context_assembly_summary") if isinstance(metadata.get("framework_context_assembly_summary"), dict) else {}
        raw = metadata.get("knowledge_retrieval_guard") or framework.get("retrieval_guard") or {}
        guard = dict(raw) if isinstance(raw, dict) else {}
        return {
            "schema_version": "netsec.knowledge_retrieval_guard/1",
            "session_id": str(guard.get("session_id") or self.task.get("conversation_id") or self.task.get("task_id") or ""),
            "round_limit": max(1, min(20, int(guard.get("round_limit") or 4))),
            "rounds_used": max(0, int(guard.get("rounds_used") or 0)),
            "token_budget": max(256, min(100_000, int(guard.get("token_budget") or 6000))),
            "tokens_used": max(0, int(guard.get("tokens_used") or 0)),
            "timeout_seconds": max(0.5, min(120.0, float(guard.get("timeout_seconds") or 20.0))),
            "failure_threshold": max(1, min(10, int(guard.get("failure_threshold") or 2))),
            "consecutive_failures": max(0, int(guard.get("consecutive_failures") or 0)),
            "circuit_open": bool(guard.get("circuit_open", False)),
            "last_failure": str(guard.get("last_failure") or "")[:500],
        }
    def _persist_knowledge_retrieval_guard(self) -> None:
        metadata = self.task.setdefault("metadata", {})
        if isinstance(metadata, dict):
            metadata["knowledge_retrieval_guard"] = dict(self.knowledge_retrieval_guard)
    def _knowledge_retrieval_blocker(self) -> str:
        guard = self.knowledge_retrieval_guard
        if guard["circuit_open"]:
            return "Knowledge retrieval circuit is open for this Agent session."
        if guard["rounds_used"] >= guard["round_limit"]:
            return f"Knowledge retrieval round limit reached ({guard['round_limit']})."
        if guard["tokens_used"] >= guard["token_budget"]:
            return f"Knowledge retrieval token budget exhausted ({guard['token_budget']})."
        return ""
    def _fit_knowledge_gateway_result(
        self,
        tool_id: str,
        result: dict[str, Any],
        arguments: dict[str, Any],
    ) -> tuple[dict[str, Any], int, bool]:
        remaining = max(0, int(self.knowledge_retrieval_guard["token_budget"]) - int(self.knowledge_retrieval_guard["tokens_used"]))
        if tool_id == "knowledge_search":
            selected: list[dict[str, Any]] = []
            used = 0
            rows = result.get("hits") if isinstance(result.get("hits"), list) else []
            for hit in rows:
                if not isinstance(hit, dict):
                    continue
                estimated = max(1, len(json.dumps(hit, ensure_ascii=False, default=str)) // 4)
                if used + estimated > remaining:
                    break
                selected.append(hit)
                used += estimated
            return {**result, "hits": selected, "information_source": "knowledge"}, used, len(selected) < len(rows)
        char_budget = min(
            max(0, remaining * 4),
            max(1, int(arguments.get("max_chars") or 6000)),
        )
        if tool_id == "knowledge_get_chunk":
            chunk = result.get("chunk") if isinstance(result.get("chunk"), dict) else {}
            text_value = str(chunk.get("text") or "")
            clipped = text_value[:char_budget]
            return (
                {**result, "chunk": {**chunk, "text": clipped}, "information_source": "knowledge"},
                max(0, len(clipped) // 4),
                len(clipped) < len(text_value),
            )
        if tool_id == "knowledge_get_section":
            text_value = str(result.get("text") or "")
            clipped = text_value[:char_budget]
            return (
                {**result, "text": clipped, "chunks": [], "information_source": "knowledge"},
                max(0, len(clipped) // 4),
                len(clipped) < len(text_value) or bool(result.get("truncated")),
            )
        if tool_id in {"knowledge_graph_expand", "knowledge_verify_citation", "knowledge_get_document_metadata"}:
            encoded = json.dumps(result, ensure_ascii=False, default=str)
            if len(encoded) <= char_budget:
                return {**result, "information_source": "knowledge"}, max(1, len(encoded) // 4), False
            compact = {
                "information_source": "knowledge",
                "truncated": True,
                "summary": _knowledge_gateway_summary(tool_id, result, arguments),
            }
            if tool_id == "knowledge_graph_expand":
                compact.update(
                    {
                        "seed_entity_ids": result.get("seed_entity_ids") or [],
                        "nodes": (result.get("nodes") or [])[:8],
                        "edges": (result.get("edges") or [])[:12],
                    }
                )
            elif tool_id == "knowledge_verify_citation":
                compact.update({key: result.get(key) for key in ("valid", "status", "reasons", "active_generation")})
            else:
                compact.update({key: result.get(key) for key in ("source", "active_generation", "chunk_count", "document", "replication")})
            compact_encoded = json.dumps(compact, ensure_ascii=False, default=str)
            return compact, max(1, min(len(compact_encoded), char_budget) // 4), True
        chunks = result.get("chunks") if isinstance(result.get("chunks"), list) else []
        selected_chunks: list[dict[str, Any]] = []
        used_chars = 0
        for chunk in chunks:
            if not isinstance(chunk, dict):
                continue
            text = str(chunk.get("text") or "")
            if used_chars >= char_budget:
                break
            remaining_chars = char_budget - used_chars
            clipped = text[:remaining_chars]
            selected_chunks.append({**chunk, "text": clipped})
            used_chars += len(clipped)
            if len(clipped) < len(text):
                break
        return (
            {**result, "chunks": selected_chunks, "information_source": "knowledge"},
            max(0, used_chars // 4),
            len(selected_chunks) < len(chunks) or any(
                str(selected.get("text") or "") != str(original.get("text") or "")
                for selected, original in zip(selected_chunks, chunks)
            ),
        )
    def _knowledge_gateway_failure(
        self,
        tool_id: str,
        arguments: dict[str, Any],
        error_type: str,
        message: str,
    ) -> Any:
        failures = int(self.knowledge_retrieval_guard["consecutive_failures"]) + 1
        self.knowledge_retrieval_guard.update(
            {
                "consecutive_failures": failures,
                "circuit_open": failures >= int(self.knowledge_retrieval_guard["failure_threshold"]),
                "last_failure": f"{error_type}: {message}"[:500],
            }
        )
        self._persist_knowledge_retrieval_guard()
        return self._synthetic_result(
            tool_id=tool_id,
            status="failed",
            summary=(
                f"Knowledge Gateway failed: {error_type}. {str(message or '')[:300]}"
                if message
                else f"Knowledge Gateway failed: {error_type}."
            ),
            stdout={"information_source": "knowledge", "retrieval_guard": self.knowledge_retrieval_guard},
            stderr=message,
            command=("knowledge-gateway", tool_id),
            request_arguments=arguments,
        )

class _ToolInspectionMixin:
    def _fetch_tool_catalog(
        self,
        *,
        agent_role: str,
        current_phase: str,
        include_hidden: bool,
        include_unregistered: bool,
        max_tools: int,
        tool_id: str,
    ) -> dict[str, Any] | None:
        """Fetch and cache the control-plane tool catalog for one claim.

        The authoritative catalog is immutable for the lifetime of a single
        worker claim; a fan-out/validation model that calls tool_search or
        tool_detail several times must not re-POST the same 300-tool payload,
        which is a pure latency/token-waste round-trip on every turn.
        """
        cache_key = (agent_role, current_phase, include_hidden, include_unregistered, max_tools)
        cached = self._tool_inspect_cache.get(cache_key)
        if cached is not None:
            return cached
        try:
            catalog = self.client.post_json(
                "/agent-tools:inspect",
                {
                    "agent_role": agent_role,
                    "current_phase": current_phase,
                    "max_tools": max_tools,
                    "include_hidden": include_hidden,
                    "include_unregistered": include_unregistered,
                },
            )
        except Exception as exc:  # noqa: BLE001 - local registry remains a fallback.
            self.session.record_event(
                "agent_worker_control_plane_tool_catalog_failed",
                {"tool_id": tool_id, "error_type": type(exc).__name__, "error": str(exc)[:500]},
            )
            return None
        if isinstance(catalog, dict):
            self._tool_inspect_cache[cache_key] = catalog
            return catalog
        return None

    def _inspect_control_plane_tools(self, tool_id: str, arguments: dict[str, Any]) -> Any | None:
        agent_role = str(self.task.get("agent_role") or "supervisor")
        if agent_role not in {"supervisor", "web_asset_intelligence", "host_pentest", "subagent"}:
            agent_role = "supervisor"
        current_phase = str(self.envelope.get("node_phase") or self.task.get("phase") or "")
        catalog = self._fetch_tool_catalog(
            agent_role=agent_role,
            current_phase=current_phase,
            include_hidden=False,
            include_unregistered=True,
            max_tools=300,
            tool_id=tool_id,
        )
        if catalog is None:
            return None

        candidates: list[dict[str, Any]] = []
        for key in ("bootstrap_tools", "callable_tools", "gated_tools", "unavailable_tools", "available_unregistered", "external_mcp_tools"):
            rows = catalog.get(key) if isinstance(catalog.get(key), list) else []
            candidates.extend(item for item in rows if isinstance(item, dict))
        if tool_id == "tool_detail":
            requested = str(arguments.get("tool_id") or "").strip().lower()
            requested_ids = _tool_id_lookup_candidates(requested)
            matched = next(
                (
                    item
                    for item in candidates
                    if any(
                        requested_form
                        in {
                            str(item.get("tool_id") or "").lower(),
                            str(item.get("binary") or "").lower(),
                            str(item.get("mcp_name") or "").lower(),
                        }
                        for requested_form in requested_ids
                    )
                ),
                None,
            )
            if matched is None:
                # The tool may exist in the registry while being phase/role
                # gated. Tell the model that instead of a misleading "not
                # found" so it can plan the right phase or request access.
                full_catalog = self._fetch_tool_catalog(
                    agent_role=agent_role,
                    current_phase="",
                    include_hidden=True,
                    include_unregistered=False,
                    max_tools=120,
                    tool_id=tool_id,
                )
                if full_catalog is not None:
                    full_candidates: list[dict[str, Any]] = []
                    for key in ("callable_tools", "gated_tools", "unavailable_tools"):
                        rows = full_catalog.get(key) if isinstance(full_catalog.get(key), list) else []
                        full_candidates.extend(item for item in rows if isinstance(item, dict))
                    hidden_match = next(
                        (
                            item
                            for item in full_candidates
                            if any(
                                requested_form
                                in {
                                    str(item.get("tool_id") or "").lower(),
                                    str(item.get("binary") or "").lower(),
                                    str(item.get("mcp_name") or "").lower(),
                                }
                                for requested_form in requested_ids
                            )
                        ),
                        None,
                    )
                    if hidden_match is not None:
                        matched = {
                            **hidden_match,
                            "phase_visible": False,
                            "callable": False,
                            "phase_note": (
                                "Tool exists in the registry but is not callable in the current role/phase. "
                                "Schema is provided; plan the phase/role where it becomes callable."
                            ),
                        }
                        status = "success"
            status = "success" if matched is not None else "invalid_arguments"
            schema_summary = _tool_schema_summary(matched)
            payload = {
                "type": "tool_detail_result",
                "tool": matched,
                # Top-level aliases so model-side jsonpath does not have to
                # guess whether the schema lives under `tool` or at the root.
                "tool_id": (matched or {}).get("tool_id") if matched else arguments.get("tool_id"),
                "input_schema": (matched or {}).get("input_schema"),
                "arguments_schema": (matched or {}).get("input_schema"),
                "schema_summary": schema_summary,
                "catalog_warnings": catalog.get("warnings") or [],
            }
            summary = (
                _localized(
                    self.envelope,
                    f"已从控制面的权威目录加载 Tool Runtime 能力 {matched.get('tool_id')}。",
                    f"Loaded Tool Runtime capability {matched.get('tool_id')} from the authoritative control-plane catalog.",
                )
                if matched is not None
                else _localized(
                    self.envelope,
                    f"当前角色/阶段的目录中未找到工具能力 {arguments.get('tool_id')}。",
                    f"Tool capability {arguments.get('tool_id')} was not found in the current role/phase catalog.",
                )
            )
            if schema_summary:
                summary = f"{summary} {schema_summary}"
                payload["summary"] = summary
        else:
            query = str(arguments.get("query") or "").strip().lower()
            limit = max(1, min(30, int(arguments.get("limit") or 8)))
            results = [
                _tool_index_row(item)
                for item in _rank_tool_search_candidates(candidates, query, limit)
            ]
            # Index rows, not full schemas: the search answer has to be scannable, and
            # the schema a call needs comes from tool_detail.  A search that returned
            # every matched schema would put the catalogue back into the context the
            # moment it was used -- the payload is a starting kit, and this is how the
            # rest is reached.
            status = "success"
            payload = {
                "type": "tool_search_result",
                "query": query,
                "results": results,
                "execution_contract": {
                    "detail": {"tool_id": "<selected tool_id>", "via": "tool_detail"},
                    "execute": {
                        "via": "tool_call",
                        "tool_id": "<selected tool_id>",
                        "arguments": "<object from tool_detail>",
                    },
                    "rule": (
                        "If a result matches the active hypothesis, inspect it and execute it "
                        "when its preconditions are satisfied; otherwise state the concrete "
                        "mismatch instead of silently abandoning the discovered capability."
                    ),
                },
                "external_mcp_server_count": len(catalog.get("external_mcp_servers") or []),
                "catalog_warnings": catalog.get("warnings") or [],
            }
            if not results:
                payload["empty_result_guidance"] = _tool_search_empty_result_guidance(
                    query
                )
            matched_ids = [
                str(item.get("tool_id") or "").strip()
                for item in results
                if str(item.get("tool_id") or "").strip()
            ]
            if results:
                summary = _localized(
                    self.envelope,
                    (
                        f"Tool Runtime 权威目录检索返回 {len(results)} 项能力结果："
                        f"{', '.join(matched_ids[:8])}。"
                    ),
                    (
                        f"Authoritative Tool Runtime search returned {len(results)} "
                        f"capability result(s): {', '.join(matched_ids[:8])}."
                    ),
                )
            else:
                guidance = payload["empty_result_guidance"]
                if guidance["kind"] == "agent_control_action":
                    summary = _localized(
                        self.envelope,
                        "检索词是 Agent 控制动作，不是工具能力；请在 decision 字段中执行，或按观测到的机制/效果重新检索。",
                        "The query names an Agent control action, not a tool capability; use the decision field or search by observed mechanism/effect.",
                    )
                else:
                    summary = _localized(
                        self.envelope,
                        "没有匹配的工具能力；请检查已有能力清单，按机制/效果/证据形态缩小检索，或明确记录能力缺口后继续。",
                        "No registered capability matched; inspect the existing capability shortlist, narrow by mechanism/effect/evidence shape, or state the concrete capability gap and continue.",
                    )
        return self._synthetic_result(
            tool_id=tool_id,
            status=status,
            summary=summary,
            stdout=payload,
            stderr="" if status == "success" else summary,
            command=("control-plane", "agent-tools:inspect", tool_id),
            request_arguments=arguments,
        )

class _OnlineSearchMixin:
    def _call_online_search(self, arguments: dict[str, Any]) -> Any:
        query = str(arguments.get("query") or "").strip()
        if not query:
            return self._synthetic_result(
                tool_id="online_search",
                status="invalid_arguments",
                summary=_localized(
                    self.envelope,
                    "online_search 需要自由文本查询或明确的 HTTP(S) URL。",
                    "online_search requires a free-text query or explicit HTTP(S) URL.",
                ),
                stdout={"error": "query_required"},
                stderr="query_required",
                command=("control-plane", "knowledge", "network-context:fetch"),
                request_arguments=arguments,
            )
        try:
            response = self.client.post_json(
                f"/engagements/{quote(self.config.engagement_id, safe='')}/knowledge/network-context:fetch",
                {
                    "actor_id": self.config.actor_id,
                    "query": query,
                    "max_results": max(1, min(10, int(arguments.get("max_results") or 5))),
                    "timeout_seconds": max(2, min(60, int(arguments.get("timeout_seconds") or 12))),
                    "ttl_seconds": max(300, min(31_536_000, int(arguments.get("ttl_seconds") or 604800))),
                    "persist_results": bool(arguments.get("persist_results", False)),
                    "tags": list(arguments.get("tags") or []),
                    "reason": str(arguments.get("reason") or "Agent requested cited network context"),
                },
            )
            search = response.get("search") if isinstance(response.get("search"), dict) else {}
            results = search.get("results") if isinstance(search.get("results"), list) else []
            summary = _localized(
                self.envelope,
                f"Direct-HTTP 联网检索为 Agent 返回 {len(results)} 条带引用结果。",
                f"Direct-HTTP network search returned {len(results)} cited result(s) for the Agent.",
            )
            return self._synthetic_result(
                tool_id="online_search",
                status="success" if results else "failed",
                summary=summary,
                stdout=response,
                stderr="" if results else "; ".join(str(item) for item in search.get("warnings") or []),
                command=("control-plane", "knowledge", "network-context:fetch"),
                request_arguments=arguments,
            )
        except Exception as exc:  # noqa: BLE001 - network failures become repairable observations.
            return self._synthetic_result(
                tool_id="online_search",
                status="failed",
                summary=_localized(
                    self.envelope,
                    f"Direct-HTTP 联网检索失败：{type(exc).__name__}: {exc}",
                    f"Direct-HTTP network search failed: {type(exc).__name__}: {exc}",
                ),
                stdout={"query": query, "error_type": type(exc).__name__, "error": str(exc)},
                stderr=str(exc),
                command=("control-plane", "knowledge", "network-context:fetch"),
                request_arguments=arguments,
            )

class _WebTrafficToolMixin:
    def _call_web_traffic_tool(self, tool_id: str, arguments: dict[str, Any]) -> Any:
        if tool_id == "http_replay_workflow":
            return self._call_http_replay_workflow(arguments)
        if tool_id == "http_state_change_workflow":
            return self._call_http_state_change_workflow(arguments)
        if tool_id == "http_replay":
            return self._call_http_replay(arguments)
        if tool_id == "http_intruder":
            return self._call_http_intruder(arguments)
        return self._synthetic_result(
            tool_id=tool_id,
            status="invalid_arguments",
            summary=_localized(
                self.envelope,
                f"未知 Web 流量工具：{tool_id}",
                f"Unknown web traffic tool: {tool_id}",
            ),
            stdout={"tool_id": tool_id, "error": "unknown_web_traffic_tool"},
            stderr="unknown_web_traffic_tool",
            command=("web-traffic", "unknown"),
            request_arguments=arguments,
        )
    def _ensure_web_traffic_template(self, arguments: dict[str, Any]) -> str:
        template_id = str(arguments.get("template_id") or "").strip()
        if template_id:
            return template_id
        url = str(
            arguments.get("url")
            or arguments.get("target")
            or arguments.get("url_template")
            or ""
        ).strip()
        if not url:
            return ""
        parsed_url = urlparse(url)
        query_params = _normalize_query_parameter_map(
            arguments.get("query_params")
        )
        if parsed_url.query:
            for key, values in parse_qs(
                parsed_url.query,
                keep_blank_values=True,
            ).items():
                query_params.setdefault(str(key), [str(item) for item in values])
            url = urlunparse(parsed_url._replace(query=""))
        try:
            payload = self.client.post_json(
                f"/engagements/{quote(self.config.engagement_id, safe='')}/web-traffic/templates",
                {
                    "actor_id": self.config.actor_id,
                    "label": str(arguments.get("label") or "agent-created"),
                    "method": str(arguments.get("method") or "GET"),
                    "url": url,
                    "headers": dict(arguments.get("headers") or {}),
                    "query_params": query_params,
                    "body": str(arguments.get("body") or ""),
                    "body_type": str(arguments.get("body_type") or "none"),
                    "cookies": dict(arguments.get("cookies") or {}),
                },
            )
        except Exception:  # noqa: BLE001 - template creation failures are observable
            return ""
        return str((payload or {}).get("template_id") or "")
    def _call_http_replay(self, arguments: dict[str, Any]) -> Any:
        template_id = self._ensure_web_traffic_template(arguments)
        if not template_id:
            return self._synthetic_result(
                tool_id="http_replay",
                status="invalid_arguments",
                summary=_localized(
                    self.envelope,
                    "http_replay 需要 template_id 或内联 url（模板自动创建）。",
                    "http_replay requires template_id or an inline url (template is created automatically).",
                ),
                stdout={"error": "template_or_url_required"},
                stderr="template_or_url_required",
                command=("web-traffic", "replay", ""),
                request_arguments=arguments,
            )
        payload: dict[str, Any] = {
            "actor_id": self.config.actor_id,
            "template_id": template_id,
            "timeout_seconds": max(1, min(60, safe_int(arguments.get("timeout_seconds"), default=15))),
        }
        if arguments.get("method"):
            payload["method"] = str(arguments["method"])
        if arguments.get("headers"):
            payload["headers_override"] = dict(arguments["headers"])
        if arguments.get("query_params"):
            payload["query_params_override"] = _normalize_query_parameter_map(
                arguments["query_params"]
            )
        if arguments.get("body") is not None:
            payload["body_override"] = str(arguments["body"])
        markers = tuple(str(item) for item in (arguments.get("assert_contains") or ()) if str(item))
        if markers:
            payload["assert_contains"] = list(markers)
        try:
            response = self.client.post_json(
                f"/engagements/{quote(self.config.engagement_id, safe='')}/web-traffic/replay",
                payload,
            )
            error = str(response.get("error") or "")
            response_status = response.get("response_status")
            assertions = (
                response.get("assertion_results")
                if isinstance(response.get("assertion_results"), dict)
                else {}
            )
            failed_assertions = sorted(
                str(marker)
                for marker, passed in assertions.items()
                if passed is not True
            )
            assertion_error = (
                "assertion_failed: " + ", ".join(failed_assertions)
                if failed_assertions
                else ""
            )
            ok = bool(response_status is not None and not error and not failed_assertions)
            diagnostic = error or assertion_error
            summary = _localized(
                self.envelope,
                (
                    f"Replay {response.get('method')} {response.get('url')} → HTTP "
                    f"{response_status}（{response.get('response_length')}B / {response.get('duration_ms')}ms）"
                    + (f"；响应未满足断言：{', '.join(failed_assertions)}。" if failed_assertions else "。")
                    if response_status is not None and not error
                    else f"Replay 失败：{diagnostic}"
                ),
                (
                    f"Replay {response.get('method')} {response.get('url')} -> HTTP "
                    f"{response_status} ({response.get('response_length')}B / {response.get('duration_ms')}ms)"
                    + (f"; assertions failed: {', '.join(failed_assertions)}." if failed_assertions else ".")
                    if response_status is not None and not error
                    else f"Replay failed: {diagnostic}"
                ),
            )
            return self._synthetic_result(
                tool_id="http_replay",
                status="success" if ok else "failed",
                summary=summary,
                stdout=response,
                stderr=diagnostic,
                command=("web-traffic", "replay", str(response.get("url") or "")),
                request_arguments=arguments,
            )
        except Exception as exc:  # noqa: BLE001 - replay failures become repairable observations
            return self._synthetic_result(
                tool_id="http_replay",
                status="failed",
                summary=_localized(
                    self.envelope,
                    f"http_replay 失败：{type(exc).__name__}: {exc}",
                    f"http_replay failed: {type(exc).__name__}: {exc}",
                ),
                stdout={"error_type": type(exc).__name__, "error": str(exc)},
                stderr=str(exc),
                command=("web-traffic", "replay", ""),
                request_arguments=arguments,
            )
    def _call_http_replay_workflow(self, arguments: dict[str, Any]) -> Any:
        """G41: capture -> modify -> replay -> compare -> evidence workflow."""

        modifications = arguments.get("modifications")
        if not isinstance(modifications, list) or not modifications:
            return self._synthetic_result(
                tool_id="http_replay_workflow",
                status="invalid_arguments",
                summary="http_replay_workflow requires a non-empty modifications list.",
                stdout={"error": "modifications_required"},
                stderr="modifications_required",
                command=("web-traffic", "replay-workflow", ""),
                request_arguments=arguments,
            )
        baseline_response = self._call_http_replay(arguments)
        baseline_payload = baseline_response.output.stdout if hasattr(baseline_response, "output") else {}
        if isinstance(baseline_payload, str):
            try:
                baseline_payload = json.loads(baseline_payload)
            except json.JSONDecodeError:
                baseline_payload = {}
        if baseline_response.output.status != "success":
            return self._synthetic_result(
                tool_id="http_replay_workflow",
                status="failed",
                summary="http_replay_workflow baseline replay failed; workflow aborted.",
                stdout={"stage": "baseline", "error": str(baseline_payload.get("error") or "")},
                stderr=str(baseline_payload.get("error") or "baseline_replay_failed"),
                command=("web-traffic", "replay-workflow", "baseline"),
                request_arguments=arguments,
            )
        modified_arguments = _apply_replay_modifications(arguments, modifications)
        modified_response = self._call_http_replay(modified_arguments)
        modified_payload = modified_response.output.stdout if hasattr(modified_response, "output") else {}
        if isinstance(modified_payload, str):
            try:
                modified_payload = json.loads(modified_payload)
            except json.JSONDecodeError:
                modified_payload = {}
        if modified_response.output.status != "success":
            return self._synthetic_result(
                tool_id="http_replay_workflow",
                status="failed",
                summary="http_replay_workflow modified replay failed; workflow aborted.",
                stdout={"stage": "modified", "error": str(modified_payload.get("error") or "")},
                stderr=str(modified_payload.get("error") or "modified_replay_failed"),
                command=("web-traffic", "replay-workflow", "modified"),
                request_arguments=arguments,
            )
        baseline_snapshot = _replay_workflow_snapshot(baseline_payload)
        modified_snapshot = _replay_workflow_snapshot(modified_payload)
        markers = [str(item) for item in (arguments.get("canary_markers") or ()) if str(item).strip()]
        differential: dict[str, Any] = {}
        try:
            differential = self.client.post_json(
                f"/engagements/{quote(self.config.engagement_id, safe='')}/evidence-diff:compare",
                {"baseline": baseline_snapshot, "candidate": modified_snapshot, "markers": markers},
            )
        except Exception as exc:  # noqa: BLE001 - comparison failure is observable but not fatal.
            differential = {"error_type": type(exc).__name__, "error": str(exc)}
        status_changed = bool((differential.get("status") or {}).get("changed", False))
        body_changed = bool((differential.get("body_similarity") or 1.0) < 0.999)
        marker_changed = bool(differential.get("marker_changed", False))
        evidence_ready = status_changed or body_changed or marker_changed
        payload = {
            "type": "http_replay_workflow",
            "stage": "completed",
            "baseline": baseline_snapshot,
            "modified": modified_snapshot,
            "modifications_applied": modifications,
            "differential": differential,
            "status_changed": status_changed,
            "body_changed": body_changed,
            "marker_changed": marker_changed,
            "evidence_ready": evidence_ready,
            "evidence_hint": (
                "Bind the response pair to a poc_contract (status/regex/length/canary) and keep the "
                "differential as before/after evidence."
                if evidence_ready
                else "No differential signal detected; try a different modification or verify the target."
            ),
        }
        return self._synthetic_result(
            tool_id="http_replay_workflow",
            status="success",
            summary=(
                f"Replay workflow completed: HTTP {baseline_snapshot.get('status')} -> "
                f"HTTP {modified_snapshot.get('status')}; evidence_ready={evidence_ready}."
            ),
            stdout=payload,
            stderr="",
            command=("web-traffic", "replay-workflow", "compare"),
            request_arguments=arguments,
        )

    def _call_http_state_change_workflow(self, arguments: dict[str, Any]) -> Any:
        """Execute a bounded state change and its compensation in one call.

        A model can promise to restore state later, but a promise is not a
        safety boundary. This workflow always runs the rollback request after
        the change request (and the optional readback), so a successful result
        means change, readback and rollback all executed and are available as evidence.
        """

        baseline = (
            _normalize_http_request_object(arguments.get("baseline"))
            if isinstance(arguments.get("baseline"), Mapping)
            and bool(arguments.get("baseline"))
            else {}
        )
        change = _normalize_http_request_object(arguments.get("change"))
        post_change_readback = _normalize_http_request_object(
            arguments.get("post_change_readback")
        )
        effect_probe = (
            dict(arguments.get("effect_probe"))
            if isinstance(arguments.get("effect_probe"), Mapping)
            else {}
        )
        effect_probe_tool_id = str(effect_probe.get("tool_id") or "").strip()
        effect_probe_arguments = (
            dict(effect_probe.get("arguments"))
            if isinstance(effect_probe.get("arguments"), Mapping)
            else {}
        )
        rollback = _normalize_http_request_object(arguments.get("rollback"))
        readback = _normalize_http_request_object(arguments.get("readback"))
        shared_headers = (
            dict(arguments.get("headers"))
            if isinstance(arguments.get("headers"), Mapping)
            else {}
        )

        def _normalize_phase(value: dict[str, Any]) -> dict[str, Any]:
            normalized = dict(value)
            if shared_headers and not isinstance(normalized.get("headers"), Mapping):
                normalized["headers"] = dict(shared_headers)
            if "query_params" in normalized:
                normalized["query_params"] = _normalize_query_parameter_map(
                    normalized.get("query_params")
                )
            for key in ("assert_contains", "assert_not_contains"):
                marker_value = normalized.get(key)
                if isinstance(marker_value, str):
                    normalized[key] = [marker_value] if marker_value.strip() else []
                elif isinstance(marker_value, (list, tuple)):
                    normalized[key] = [
                        str(item) for item in marker_value if str(item).strip()
                    ]
            return normalized

        baseline = _normalize_phase(baseline) if baseline else {}
        change = _normalize_phase(change)
        post_change_readback = _normalize_phase(post_change_readback)
        rollback = _normalize_phase(rollback)
        readback = _normalize_phase(readback)
        cross_site_origin = str(arguments.get("cross_site_origin") or "").strip()
        if cross_site_origin:
            parsed_origin = urlparse(cross_site_origin)
            parsed_change_origin = urlparse(
                str(change.get("url") or change.get("target") or "")
            )
            normalized_origin = (
                f"{parsed_origin.scheme}://{parsed_origin.netloc}"
                if parsed_origin.scheme in {"http", "https"} and parsed_origin.netloc
                else ""
            )
            target_origin = (
                f"{parsed_change_origin.scheme}://{parsed_change_origin.netloc}"
                if parsed_change_origin.scheme in {"http", "https"}
                and parsed_change_origin.netloc
                else ""
            )
            if not normalized_origin or not target_origin:
                return self._synthetic_result(
                    tool_id="http_state_change_workflow",
                    status="invalid_arguments",
                    summary=(
                        "cross_site_origin must be an absolute http(s) origin and "
                        "the change request must use an absolute http(s) URL; no "
                        "mutation was executed."
                    ),
                    stdout={
                        "type": "http_state_change_workflow",
                        "stage": "preflight",
                        "error": "cross_site_origin_invalid",
                        "mutation_executed": False,
                    },
                    stderr="cross_site_origin_invalid",
                    command=(
                        "web-traffic",
                        "state-change-workflow",
                        "cross-site-preflight",
                    ),
                    request_arguments=arguments,
                )
            if normalized_origin.casefold() == target_origin.casefold():
                return self._synthetic_result(
                    tool_id="http_state_change_workflow",
                    status="invalid_arguments",
                    summary=(
                        "cross_site_origin must differ from the target origin; no "
                        "mutation was executed."
                    ),
                    stdout={
                        "type": "http_state_change_workflow",
                        "stage": "preflight",
                        "error": "cross_site_origin_is_same_origin",
                        "mutation_executed": False,
                    },
                    stderr="cross_site_origin_is_same_origin",
                    command=(
                        "web-traffic",
                        "state-change-workflow",
                        "cross-site-preflight",
                    ),
                    request_arguments=arguments,
                )
            change_headers = (
                dict(change.get("headers"))
                if isinstance(change.get("headers"), Mapping)
                else {}
            )
            cookie_present = any(
                str(name).casefold() == "cookie" and str(value).strip()
                for name, value in change_headers.items()
            )
            for header_name in ("origin", "referer"):
                existing = next(
                    (
                        str(value)
                        for name, value in change_headers.items()
                        if str(name).casefold() == header_name
                    ),
                    "",
                )
                if existing and existing.casefold() != normalized_origin.casefold():
                    return self._synthetic_result(
                        tool_id="http_state_change_workflow",
                        status="invalid_arguments",
                        summary=(
                            f"change.{header_name} conflicts with cross_site_origin; "
                            "no mutation was executed."
                        ),
                        stdout={
                            "type": "http_state_change_workflow",
                            "stage": "preflight",
                            "error": f"cross_site_{header_name}_conflict",
                            "mutation_executed": False,
                        },
                        stderr=f"cross_site_{header_name}_conflict",
                        command=(
                            "web-traffic",
                            "state-change-workflow",
                            "cross-site-preflight",
                        ),
                        request_arguments=arguments,
                    )
            change_blob = unquote(
                json.dumps(change, ensure_ascii=False, default=str)
            ).casefold()
            token_present = bool(
                re.search(
                    r"(?:csrf_token|user_token|authenticity_token|xsrf_token)"
                    r"[\"']?\s*[:=]",
                    change_blob,
                )
            )
            if not cookie_present:
                return self._synthetic_result(
                    tool_id="http_state_change_workflow",
                    status="invalid_arguments",
                    summary=(
                        "cross_site_origin requires the change request to carry the "
                        "existing target session Cookie; no mutation was executed."
                    ),
                    stdout={
                        "type": "http_state_change_workflow",
                        "stage": "preflight",
                        "error": "cross_site_session_cookie_required",
                        "mutation_executed": False,
                    },
                    stderr="cross_site_session_cookie_required",
                    command=(
                        "web-traffic",
                        "state-change-workflow",
                        "cross-site-preflight",
                    ),
                    request_arguments=arguments,
                )
            if token_present:
                return self._synthetic_result(
                    tool_id="http_state_change_workflow",
                    status="invalid_arguments",
                    summary=(
                        "cross_site_origin is incompatible with a change carrying an "
                        "anti-CSRF token; no mutation was executed."
                    ),
                    stdout={
                        "type": "http_state_change_workflow",
                        "stage": "preflight",
                        "error": "cross_site_anti_csrf_token_present",
                        "mutation_executed": False,
                    },
                    stderr="cross_site_anti_csrf_token_present",
                    command=(
                        "web-traffic",
                        "state-change-workflow",
                        "cross-site-preflight",
                    ),
                    request_arguments=arguments,
                )
            change_headers = {
                **change_headers,
                "Origin": normalized_origin,
                "Referer": normalized_origin + "/",
            }
            change["headers"] = change_headers
            arguments["change"] = change
        for phase_name, phase_request in (
            ("baseline", baseline),
            ("change", change),
            ("post_change_readback", post_change_readback),
            ("rollback", rollback),
            ("readback", readback),
        ):
            if not phase_request or "assert_status" not in phase_request:
                continue
            try:
                phase_request["assert_status"] = list(
                    _normalize_assert_status(phase_request.get("assert_status"))
                )
            except ValueError as exc:
                return self._synthetic_result(
                    tool_id="http_state_change_workflow",
                    status="invalid_arguments",
                    summary=(
                        f"Invalid assert_status in {phase_name}: expected an HTTP "
                        "status or list of HTTP statuses; no mutation was executed."
                    ),
                    stdout={
                        "type": "http_state_change_workflow",
                        "stage": "preflight",
                        "error": str(exc),
                        "invalid_phase": phase_name,
                        "mutation_executed": False,
                    },
                    stderr=str(exc),
                    command=(
                        "web-traffic",
                        "state-change-workflow",
                        "assert-status-invalid",
                    ),
                    request_arguments=arguments,
                )
        bad_phase_cookie_paths = invalid_cookie_jar_paths(
            {
                "baseline": baseline,
                "change": change,
                "post_change_readback": post_change_readback,
                "rollback": rollback,
                "readback": readback,
            }
        )
        if bad_phase_cookie_paths:
            return self._synthetic_result(
                tool_id="http_state_change_workflow",
                status="invalid_arguments",
                summary=(
                    "A workflow phase contains a cookie-jar path outside artifacts/ "
                    "or tmp/; no mutation was executed."
                ),
                stdout={
                    "type": "http_state_change_workflow",
                    "stage": "preflight",
                    "error": "invalid_cookie_jar_path",
                    "invalid_paths": bad_phase_cookie_paths,
                    "mutation_executed": False,
                },
                stderr="invalid_cookie_jar_path",
                command=(
                    "web-traffic",
                    "state-change-workflow",
                    "phase-preflight",
                ),
                request_arguments=arguments,
            )
        direct_transaction = any(
            request.get("multipart_file") or request.get("multipart_fields")
            for request in (baseline, change, post_change_readback, rollback, readback)
        )
        if not change or not rollback or not readback:
            return self._synthetic_result(
                tool_id="http_state_change_workflow",
                status="invalid_arguments",
                summary=(
                    "http_state_change_workflow requires change, rollback and readback "
                    "request objects; each may be direct or wrapped in arguments/request."
                ),
                stdout={"error": "change_rollback_and_readback_required"},
                stderr="change_rollback_and_readback_required",
                command=("web-traffic", "state-change-workflow", ""),
                request_arguments=arguments,
            )
        # Before writing, verify that the declared post-rollback readback can
        # actually distinguish restoration from the mutated state. A rollback
        # that merely writes a second marker cannot prove cleanup of the first.
        post_readback_url = str(
            post_change_readback.get("url")
            or post_change_readback.get("target")
            or ""
        ).strip()
        rollback_readback_url = str(
            readback.get("url") or readback.get("target") or ""
        ).strip()
        if post_readback_url and rollback_readback_url:
            post_markers = {
                str(item).strip()
                for item in post_change_readback.get("assert_contains") or ()
                if str(item).strip()
            }
            baseline_markers = {
                str(item).strip()
                for item in baseline.get("assert_contains") or ()
                if str(item).strip()
            }
            absent_markers = {
                str(item).strip()
                for item in readback.get("assert_not_contains") or ()
                if str(item).strip()
            }
            restored_markers = {
                str(item).strip()
                for item in readback.get("assert_contains") or ()
                if str(item).strip()
            }
            same_readback_surface = post_readback_url.rstrip("/") == (
                rollback_readback_url.rstrip("/")
            )
            proves_marker_removal = bool(post_markers.intersection(absent_markers))
            baseline_status = {
                int(item)
                for item in baseline.get("assert_status") or ()
                if str(item).strip().lstrip("-").isdigit()
            }
            rollback_status = {
                int(item)
                for item in readback.get("assert_status") or ()
                if str(item).strip().lstrip("-").isdigit()
            }
            proves_same_absent_state = bool(
                baseline_status
                and baseline_status == rollback_status
                and proves_marker_removal
            )
            proves_baseline_restored = bool(
                baseline_markers
                and baseline_markers.issubset(restored_markers)
            )
            if post_markers and not (
                (
                    same_readback_surface
                    and (proves_marker_removal or proves_baseline_restored)
                )
                or proves_same_absent_state
            ):
                summary = (
                    "Rollback readback cannot prove restoration: repeat the exact "
                    "post-change readback surface and assert the change marker is "
                    "absent, or assert the complete baseline identity. No mutation "
                    "was executed."
                )
                return self._synthetic_result(
                    tool_id="http_state_change_workflow",
                    status="invalid_arguments",
                    summary=summary,
                    stdout={
                        "type": "http_state_change_workflow",
                        "stage": "preflight",
                        "error": "rollback_readback_does_not_prove_restoration",
                        "mutation_executed": False,
                        "change_markers": sorted(post_markers),
                        "baseline_markers": sorted(baseline_markers),
                        "readback_assert_contains": sorted(restored_markers),
                        "readback_assert_not_contains": sorted(absent_markers),
                        "post_change_readback_url": post_readback_url,
                        "rollback_readback_url": rollback_readback_url,
                    },
                    stderr="rollback_readback_does_not_prove_restoration",
                    command=(
                        "web-traffic",
                        "state-change-workflow",
                        "restoration-preflight",
                    ),
                    request_arguments=arguments,
                )
        if effect_probe and (
            effect_probe_tool_id
            not in {"browser_verify", "interaction_poll"}
            or not effect_probe_arguments
        ):
            return self._synthetic_result(
                tool_id="http_state_change_workflow",
                status="invalid_arguments",
                summary=(
                    "effect_probe requires tool_id=browser_verify|interaction_poll "
                    "and a non-empty arguments object; no mutation was executed."
                ),
                stdout={"error": "effect_probe_invalid"},
                stderr="effect_probe_invalid",
                command=("web-traffic", "state-change-workflow", "effect-probe-invalid"),
                request_arguments=arguments,
            )
        bad_cookie_paths = invalid_cookie_jar_paths(effect_probe_arguments)
        if bad_cookie_paths:
            return self._synthetic_result(
                tool_id="http_state_change_workflow",
                status="invalid_arguments",
                summary=(
                    "effect_probe contains a cookie-jar path outside artifacts/ or "
                    "tmp/; no mutation was executed."
                ),
                stdout={
                    "type": "http_state_change_workflow",
                    "stage": "preflight",
                    "error": "invalid_cookie_jar_path",
                    "invalid_paths": bad_cookie_paths,
                    "mutation_executed": False,
                },
                stderr="invalid_cookie_jar_path",
                command=(
                    "web-traffic",
                    "state-change-workflow",
                    "effect-probe-preflight",
                ),
                request_arguments=arguments,
            )
        credential_mutation = bool(
            re.search(
                r"(change[_-]?password|password_(?:new|conf)|seclev_submit|security_level)",
                json.dumps(
                    {
                        "change": change,
                        "post_change_readback": post_change_readback,
                    },
                    ensure_ascii=False,
                    default=str,
                ).lower(),
            )
        )
        if credential_mutation and not baseline:
            return self._synthetic_result(
                tool_id="http_state_change_workflow",
                status="invalid_arguments",
                summary=(
                    "credential state changes require a baseline request that reads the exact pre-change state; "
                    "the same semantic readback must be repeated after rollback."
                ),
                stdout={"error": "credential_baseline_required"},
                stderr="credential_baseline_required",
                command=("web-traffic", "state-change-workflow", "baseline-required"),
                request_arguments=arguments,
            )
        auto_baseline_generated = False
        upload_request_preflight = bool(
            change.get("multipart_file") or change.get("multipart_fields")
        )
        if upload_request_preflight and not baseline:
            cleanup_readback = (
                readback
                if isinstance(readback, Mapping) and readback.get("url")
                else post_change_readback
                if isinstance(post_change_readback, Mapping)
                and post_change_readback.get("url")
                else {}
            )
            cleanup_url = str(
                cleanup_readback.get("url")
                or cleanup_readback.get("target")
                or ""
            ).strip()
            if cleanup_url:
                # The uploaded artifact path is normally absent before the
                # write. Recording that exact GET state gives cleanup a
                # meaningful baseline; the same URL after rollback must return
                # to the same absence/content identity.
                baseline = {
                    "url": cleanup_url,
                    "method": "GET",
                    "headers": dict(cleanup_readback.get("headers") or {}),
                }
                auto_baseline_generated = True
        if (
            not baseline
            and change
            and str(change.get("method") or "GET").strip().upper()
            in {"POST", "PUT", "PATCH", "DELETE"}
            and not change.get("multipart_file")
            and not change.get("multipart_fields")
            and str(change.get("body_type") or "none").strip().lower()
            in {"form", "none"}
        ):
            # A write workflow needs a pre-change observation for restoration
            # proof and, for HTML forms, the live anti-CSRF token. Synthesize
            # that read-only baseline from the exact change transport when the
            # caller omitted it. Credential mutations still require an explicit
            # baseline contract above.
            baseline = {
                "url": str(change.get("url") or change.get("target") or "").strip(),
                "method": "GET",
                "headers": dict(change.get("headers") or {}),
            }
            auto_baseline_generated = bool(baseline.get("url"))
        auto_form_token_injected = ""
        auto_form_fields_aligned: list[str] = []

        def _uses_direct_transport(request: Mapping[str, Any]) -> bool:
            return bool(
                direct_transaction
                or request.get("multipart_file")
                or request.get("multipart_fields")
            )

        def _call_phase(phase_name: str, request: Mapping[str, Any]) -> Any:
            if not _uses_direct_transport(request):
                return self._call_http_replay(dict(request))
            transport_arguments = {
                key: value
                for key, value in request.items()
                if key
                not in {
                    "assert_contains",
                    "assert_status",
                    "assert_not_contains",
                }
            }
            # Delegating a workflow phase to curl_http_probe still goes through
            # the target tool's own argument contract.  The outer workflow has
            # the audit reason; the nested transport call must carry it too or
            # multipart uploads are rejected before any request reaches the
            # target.
            transport_arguments.setdefault(
                "reason", f"http_state_change_workflow:{phase_name}"
            )
            return self._call_tool_runtime("curl_http_probe", transport_arguments)

        def _snapshot(result: Any) -> dict[str, Any]:
            payload = getattr(getattr(result, "output", None), "stdout", {})
            if isinstance(payload, str):
                try:
                    payload = json.loads(payload)
                except json.JSONDecodeError:
                    output = getattr(result, "output", None)
                    match = re.search(
                        r"HTTP/\d(?:\.\d)?\s+(\d{3})",
                        f"{getattr(output, 'summary', '')}\n{payload}",
                    )
                    return {
                        "status": int(match.group(1)) if match else None,
                        "body": str(payload or ""),
                    }
            snapshot = _replay_workflow_snapshot(payload if isinstance(payload, dict) else {})
            if snapshot.get("status") is None:
                output = getattr(result, "output", None)
                match = re.search(r"HTTP/\d(?:\.\d)?\s+(\d{3})", str(getattr(output, "summary", "") or ""))
                if match:
                    snapshot["status"] = int(match.group(1))
            return snapshot

        def _request_verified(
            result: Any,
            request: Mapping[str, Any],
            snapshot: Mapping[str, Any],
        ) -> bool:
            output = getattr(result, "output", None)
            if str(getattr(output, "status", "") or "").lower() != "success":
                return False
            if not _assert_status_matches(
                request.get("assert_status"),
                snapshot.get("status"),
            ):
                return False
            response_text = "\n".join(
                (
                    str(getattr(output, "summary", "") or ""),
                    str(getattr(output, "stdout", "") or ""),
                    json.dumps(snapshot, ensure_ascii=False, default=str),
                )
            )
            contains_markers = [
                str(marker)
                for marker in (request.get("assert_contains") or ())
                if str(marker)
            ]
            assertion_results = snapshot.get("assertions")
            assertion_results = (
                assertion_results if isinstance(assertion_results, Mapping) else {}
            )
            # The replay response keeps only an 800-character model-facing
            # preview, while assertion_results is evaluated against the complete
            # response before projection. Rechecking contains markers against
            # the truncated preview made a valid "Password Changed" result fail
            # whenever that text appeared later in a normal HTML page.
            if contains_markers and all(
                marker in assertion_results for marker in contains_markers
            ):
                if not all(bool(assertion_results.get(marker)) for marker in contains_markers):
                    return False
            elif any(marker not in response_text for marker in contains_markers):
                return False
            if any(
                str(marker) in response_text
                for marker in (request.get("assert_not_contains") or ())
                if str(marker)
            ):
                return False
            return True

        def _request_transport_verified(
            result: Any,
            request: Mapping[str, Any],
            snapshot: Mapping[str, Any],
        ) -> bool:
            """Verify transport and status only.

            Some state changes are proved by an independent effect oracle rather
            than by the mutation response body. In that case the response still
            has to be a successfully accepted request, but it need not echo the
            marker that the browser later executes.
            """

            output = getattr(result, "output", None)
            return bool(
                str(getattr(output, "status", "") or "").lower() == "success"
                and _assert_status_matches(
                    request.get("assert_status"),
                    snapshot.get("status"),
                )
            )

        def _snapshot_identity(snapshot: Mapping[str, Any]) -> str:
            return _state_change_snapshot_identity(snapshot)

        def _phase_has_assertion(request: Mapping[str, Any]) -> bool:
            return bool(
                request.get("assert_status")
                or request.get("assert_contains")
                or request.get("assert_not_contains")
            )

        def _phase_has_content_assertion(request: Mapping[str, Any]) -> bool:
            # HTTP 200 only says that a request was transported. It does not
            # say the server performed the requested effect. R111 labelled a
            # rejected upload page ("Your image was not uploaded") as a verified
            # state change because assert_status=200 was the sole assertion.
            return bool(
                request.get("assert_contains")
                or request.get("assert_not_contains")
            )

        def _contains_credential_write(request: Mapping[str, Any]) -> bool:
            serialized = json.dumps(request, ensure_ascii=False, default=str).casefold()
            return bool(
                re.search(
                    r"password[_-]?(?:new|conf|confirm)|new[_-]?password|confirm[_-]?password",
                    serialized,
                )
            )

        def _phase_transport_identity(request: Mapping[str, Any]) -> str:
            transport = {
                key: value
                for key, value in request.items()
                if key
                not in {
                    "reason",
                    "comment",
                    "assert_status",
                    "assert_contains",
                    "assert_not_contains",
                }
            }
            return json.dumps(
                transport,
                ensure_ascii=False,
                sort_keys=True,
                default=str,
            )

        def _readback_names_uploaded_artifact(request: Mapping[str, Any]) -> bool:
            multipart_file = change.get("multipart_file")
            if not isinstance(multipart_file, Mapping):
                return False
            filename = str(multipart_file.get("filename") or "").strip()
            url = str(request.get("url") or request.get("target") or "").strip()
            if not filename or not url:
                return False
            path = unquote(urlparse(url).path).rstrip("/")
            return path.rsplit("/", 1)[-1].casefold() == filename.casefold()

        def _read_only_baseline(request: Mapping[str, Any]) -> dict[str, Any]:
            """Strip write-shaped fields from a credential pre-state oracle."""

            sanitized = dict(request)
            sanitized["method"] = "GET"
            for key in (
                "body",
                "body_type",
                "data",
                "form",
                "query_params",
                "multipart_file",
                "multipart_fields",
            ):
                sanitized.pop(key, None)
            for key in ("url", "target", "url_template"):
                value = str(sanitized.get(key) or "")
                if value:
                    parsed = urlparse(value)
                    kept_query = [
                        (name, item)
                        for name, item in parse_qsl(
                            parsed.query,
                            keep_blank_values=True,
                        )
                        if not re.search(
                            r"password[_-]?(?:new|conf|confirm)|new[_-]?password|confirm[_-]?password",
                            name,
                            re.IGNORECASE,
                        )
                    ]
                    sanitized[key] = urlunsplit(
                        (
                            parsed.scheme,
                            parsed.netloc,
                            parsed.path,
                            urlencode(kept_query, doseq=True),
                            "",
                        )
                    )
            return sanitized

        if credential_mutation and not _phase_has_assertion(baseline):
            return self._synthetic_result(
                tool_id="http_state_change_workflow",
                status="invalid_arguments",
                summary=(
                    "credential baseline requires assert_status/assert_contains/assert_not_contains "
                    "so the original state is independently verified before any write."
                ),
                stdout={"error": "credential_baseline_assertion_required"},
                stderr="credential_baseline_assertion_required",
                command=("web-traffic", "state-change-workflow", "baseline-assertion-required"),
                request_arguments=arguments,
            )
        if credential_mutation:
            # A credential baseline is always a read-only state oracle. Apply the
            # same canonical transport to the pre-state and post-rollback reads
            # regardless of whether the model happened to copy write fields into
            # only one side. Only credential-write query fields are removed;
            # selectors and ordinary state-oracle parameters remain intact.
            baseline = _read_only_baseline(baseline)
            arguments["baseline"] = baseline
            if readback:
                readback = _read_only_baseline(readback)
                arguments["readback"] = readback

        change_has_independent_effect_oracle = bool(
            change.get("assert_status")
            and (
                _phase_has_content_assertion(post_change_readback)
                or (
                    effect_probe
                    and effect_probe_tool_id
                    in {"browser_verify", "interaction_poll"}
                    and effect_probe_arguments
                )
            )
        )
        missing_semantic_phases = []
        if not _phase_has_content_assertion(change) and not (
            change_has_independent_effect_oracle
        ):
            missing_semantic_phases.append("change")
        if not _phase_has_content_assertion(readback):
            missing_semantic_phases.append("readback")
        if missing_semantic_phases:
            return self._synthetic_result(
                tool_id="http_state_change_workflow",
                status="invalid_arguments",
                summary=(
                    "State-change workflow requires a content assertion for "
                    + ", ".join(missing_semantic_phases)
                    + "; assert_status alone cannot prove an effect."
                ),
                stdout={
                    "type": "http_state_change_workflow",
                    "stage": "preflight",
                    "error": "content_assertion_required",
                    "missing_phases": missing_semantic_phases,
                },
                stderr="state_change_content_assertion_required",
                command=("web-traffic", "state-change-workflow", "assertion-required"),
                request_arguments=arguments,
            )
        if credential_mutation and _phase_transport_identity(
            baseline
        ) != _phase_transport_identity(readback):
            return self._synthetic_result(
                tool_id="http_state_change_workflow",
                status="invalid_arguments",
                summary=(
                    "credential baseline and post-rollback readback must use the same transport request; "
                    "only their expected assertions may differ."
                ),
                stdout={"error": "credential_baseline_readback_mismatch"},
                stderr="credential_baseline_readback_mismatch",
                command=("web-traffic", "state-change-workflow", "baseline-readback-mismatch"),
                request_arguments=arguments,
            )

        # A failed or timed-out change may still have reached the server.  Run the
        # compensation after every attempted change so safety does not depend on
        # whether the first response was observable.  Upload proof additionally
        # needs a readback before compensation: after deletion, a 404 proves
        # cleanup but can no longer prove that the uploaded artifact existed.
        baseline_result = _call_phase("baseline", baseline) if baseline else None
        baseline_snapshot = _snapshot(baseline_result) if baseline_result is not None else None
        baseline_ok = baseline_result is None or _request_verified(
            baseline_result,
            baseline,
            baseline_snapshot or {},
        )
        if not baseline_ok:
            observed_forms = _extract_html_forms(
                (baseline_snapshot or {}).get("body")
            )
            first_form = observed_forms[0] if observed_forms else {}
            return self._synthetic_result(
                tool_id="http_state_change_workflow",
                status="failed",
                summary="State-change workflow stopped at baseline; no mutation was executed.",
                stdout={
                    "type": "http_state_change_workflow",
                    "stage": "baseline",
                    "baseline": baseline_snapshot,
                    "baseline_verified": False,
                    "change_executed": False,
                    "rollback_attempted": False,
                    "repair_facts": {
                        "schema_version": "netsec.state_change_repair_facts/1",
                        "failure_stage": "baseline",
                        "failed_action_kind": "http_state_change_workflow",
                        "error_type": "state_change_semantic_contract",
                        "error": str(
                            baseline_result.output.stderr
                            or baseline_result.output.summary
                        )[:900],
                        "instruction": (
                            "Read the exact baseline response, then use the observed "
                            "form field names and status markers. Do not repeat a "
                            "misspelled field or an assumed status."
                        ),
                        "available_fields": [
                            field
                            for form in observed_forms
                            for field in form.get("fields") or ()
                            if isinstance(field, Mapping)
                        ][:16],
                        "available_form_action": str(
                            first_form.get("action") or ""
                        ),
                        "available_form_method": str(
                            first_form.get("method") or ""
                        ),
                        "expected_baseline_status": list(
                            _normalize_assert_status(
                                baseline.get("assert_status")
                            )
                        ),
                        "actual_baseline_status": (baseline_snapshot or {}).get(
                            "status"
                        ),
                    },
                    "errors": [str(baseline_result.output.stderr or baseline_result.output.summary)],
                },
                stderr=str(baseline_result.output.stderr or baseline_result.output.summary),
                command=("web-traffic", "state-change-workflow", "baseline"),
                request_arguments=arguments,
            )

        if change and baseline_snapshot:
            aligned_body, auto_form_fields_aligned = (
                _canonicalize_form_body_field_names(
                    change.get("body"),
                    _extract_html_forms(
                        (baseline_snapshot or {}).get("body")
                    ),
                )
            )
            if auto_form_fields_aligned:
                change["body"] = aligned_body
                arguments["change"] = change
            change_body_type = str(
                change.get("body_type") or "none"
            ).strip().lower()
            change_method = str(change.get("method") or "GET").strip().upper()
            if (
                change_method in {"POST", "PUT", "PATCH"}
                and change_body_type in {"form", "none"}
                and not change.get("multipart_file")
                and not change.get("multipart_fields")
                and not cross_site_origin
            ):
                token_name, token_value = _extract_html_form_token(
                    baseline_snapshot.get("body")
                )
                if token_name and token_value:
                    body = change.get("body")
                    if isinstance(body, Mapping):
                        if token_name not in body:
                            change["body"] = {**dict(body), token_name: token_value}
                            auto_form_token_injected = token_name
                    else:
                        body_text = str(body or "")
                        if not re.search(
                            rf"(?:^|&){re.escape(token_name)}=",
                            body_text,
                        ):
                            change["body"] = (
                                f"{body_text}&{token_name}={token_value}"
                                if body_text
                                else f"{token_name}={token_value}"
                            )
                            if change_body_type == "none":
                                change["body_type"] = "form"
                            auto_form_token_injected = token_name

        change_result = _call_phase("change", change)
        post_change_result = (
            _call_phase("post_change_readback", post_change_readback)
            if post_change_readback
            else None
        )
        upload_parent_directory_request = (
            _upload_parent_directory_request(arguments)
            if change.get("multipart_file") or change.get("multipart_fields")
            else {}
        )
        upload_parent_directory_result = (
            _call_phase(
                "upload_parent_directory",
                upload_parent_directory_request,
            )
            if upload_parent_directory_request
            else None
        )
        effect_probe_runtime_arguments = dict(effect_probe_arguments)
        if effect_probe_runtime_arguments:
            effect_probe_runtime_arguments.setdefault(
                "reason",
                "http_state_change_workflow:effect_probe",
            )
        effect_probe_result = (
            self._call_tool_runtime(
                effect_probe_tool_id,
                effect_probe_runtime_arguments,
            )
            if effect_probe
            else None
        )
        rollback_result = _call_phase("rollback", rollback)
        readback_result = _call_phase("readback", readback)

        change_snapshot = _snapshot(change_result)
        post_change_snapshot = (
            _snapshot(post_change_result) if post_change_result is not None else None
        )
        upload_parent_directory_snapshot = (
            _snapshot(upload_parent_directory_result)
            if upload_parent_directory_result is not None
            else None
        )
        upload_parent_directory_payload: dict[str, Any] | None = None
        if upload_parent_directory_request:
            parent_body = str(
                (upload_parent_directory_snapshot or {}).get("body") or ""
            )
            parent_status = int(
                (upload_parent_directory_snapshot or {}).get("status") or 0
            )
            uploaded_filename = str(
                (change.get("multipart_file") or {}).get("filename")
                if isinstance(change.get("multipart_file"), Mapping)
                else ""
            ).strip()
            upload_parent_directory_payload = {
                "url": upload_parent_directory_request.get("url"),
                "status": parent_status,
                "uploaded_filename": uploaded_filename,
                "body_preview": parent_body[:2_000],
            }
        effect_probe_payload: dict[str, Any] = {}
        if effect_probe_result is not None:
            raw_effect_payload = getattr(
                getattr(effect_probe_result, "output", None),
                "stdout",
                {},
            )
            if isinstance(raw_effect_payload, str):
                try:
                    raw_effect_payload = json.loads(raw_effect_payload)
                except json.JSONDecodeError:
                    raw_effect_payload = {"body": raw_effect_payload}
            if isinstance(raw_effect_payload, Mapping):
                effect_probe_payload = dict(raw_effect_payload)
                for nested_key in ("result", "data"):
                    nested_payload = effect_probe_payload.get(nested_key)
                    if isinstance(nested_payload, Mapping):
                        effect_probe_payload = {
                            **effect_probe_payload,
                            **nested_payload,
                        }
        rollback_snapshot = _snapshot(rollback_result)
        readback_snapshot = (
            _snapshot(readback_result) if readback_result is not None else None
        )
        change_ok = _request_verified(
            change_result,
            change,
            change_snapshot,
        ) and _phase_has_content_assertion(change)
        post_change_ok = post_change_result is None or _request_verified(
            post_change_result,
            post_change_readback,
            post_change_snapshot or {},
        ) and (
            not post_change_readback
            or _phase_has_content_assertion(post_change_readback)
        )
        upload_request = bool(
            change.get("multipart_file") or change.get("multipart_fields")
        )
        upload_readback_exact = bool(
            not upload_request
            or _readback_names_uploaded_artifact(post_change_readback)
        )
        if (
            upload_request
            and post_change_result is not None
            and post_change_ok
            and post_change_readback
            and _phase_has_content_assertion(post_change_readback)
            and upload_readback_exact
        ):
            # For multipart writes, the independent post-change readback is the
            # stronger acceptance signal. A target may omit or change the
            # human-readable success string while still serving the uploaded
            # bytes. The response must name the exact uploaded artifact; a
            # parent-directory autoindex is an observation, not proof that the
            # child file exists.
            change_ok = True
        effect_probe_status = (
            str(getattr(getattr(effect_probe_result, "output", None), "status", "") or "")
            .strip()
            .lower()
            if effect_probe_result is not None
            else ""
        )
        if not effect_probe:
            effect_probe_ok = True
        elif effect_probe_tool_id == "browser_verify":
            effect_probe_ok = bool(
                effect_probe_status == "success"
                and effect_probe_payload.get("execution_observed") is True
            )
        else:
            records = effect_probe_payload.get("records")
            effect_probe_ok = bool(
                effect_probe_status == "success"
                and isinstance(records, list)
                and records
            )
        change_transport_ok = _request_transport_verified(
            change_result,
            change,
            change_snapshot,
        )
        post_change_transport_ok = bool(
            post_change_result is None
            or _request_transport_verified(
                post_change_result,
                post_change_readback,
                post_change_snapshot or {},
            )
        )
        if (
            change_transport_ok
            and post_change_result is not None
            and post_change_ok
            and _phase_has_content_assertion(post_change_readback)
            and upload_readback_exact
        ):
            # A state-changing endpoint may return a generic acknowledgement
            # while the durable effect is visible only through an independent
            # readback. R170's stored-XSS mutation was rejected because the POST
            # body did not echo the marker even though the readback contract was
            # the authoritative effect oracle. Keep transport/status and the
            # readback requirement, but do not require the same marker twice.
            change_ok = True
        if (
            effect_probe_tool_id == "browser_verify"
            and effect_probe_ok
            and change_transport_ok
            and post_change_transport_ok
        ):
            # A browser-executed target effect is a stronger state oracle than a
            # human-readable marker in the write response. Stored XSS commonly
            # returns a generic success page while the injected script executes
            # on the independent read. Keep the transport/status checks and the
            # rollback/restoration checks; replace only the marker-based change
            # assertion for this exact effect shape.
            change_ok = True
            post_change_ok = True
        # Rollback transport can be a bodyless DELETE/204. Its semantic proof is
        # the independently asserted readback below, not a fabricated body
        # marker on the deletion response.
        rollback_ok = _request_verified(
            rollback_result,
            rollback,
            rollback_snapshot,
        )
        readback_ok = readback_result is None or _request_verified(
            readback_result,
            readback,
            readback_snapshot or {},
        ) and (not readback or _phase_has_content_assertion(readback))
        restored_to_baseline: bool | None = None
        if baseline_snapshot is not None and readback_snapshot is not None:
            restored_to_baseline = bool(
                _snapshot_identity(baseline_snapshot)
                == _snapshot_identity(readback_snapshot)
                or (
                    baseline_ok
                    and readback_ok
                    and _phase_has_assertion(baseline)
                    and _phase_has_assertion(readback)
                )
            )
        rollback_executed = rollback_snapshot.get("status") is not None
        errors: list[str] = []
        if not baseline_ok:
            errors.append(
                "baseline: "
                + str(baseline_result.output.stderr or baseline_result.output.summary)
            )
        if not change_ok:
            errors.append(
                "change: "
                + str(change_result.output.stderr or change_result.output.summary)
            )
        if not post_change_ok:
            errors.append(
                "post_change_readback: "
                + str(
                    post_change_result.output.stderr
                    or post_change_result.output.summary
                )
            )
        if effect_probe and not effect_probe_ok:
            error_output = getattr(effect_probe_result, "output", None)
            errors.append(
                "effect_probe: "
                + str(
                    getattr(error_output, "stderr", "")
                    or getattr(error_output, "summary", "")
                    or "effect was not observed"
                )
            )
        if not rollback_ok:
            errors.append(
                "rollback: "
                + str(rollback_result.output.stderr or rollback_result.output.summary)
            )
        if not readback_ok and readback_result is not None:
            errors.append(
                "readback: "
                + str(readback_result.output.stderr or readback_result.output.summary)
            )
        if not baseline_ok:
            stage = "baseline"
        elif not rollback_ok:
            stage = "rollback"
        elif restored_to_baseline is False:
            stage = "restoration_mismatch"
        elif upload_request and not upload_readback_exact:
            stage = "post_change_readback"
        elif not change_ok:
            stage = "change"
        elif not post_change_ok:
            stage = "post_change_readback"
        elif effect_probe and not effect_probe_ok:
            stage = "effect_probe"
        elif not readback_ok:
            stage = "readback"
        else:
            stage = "completed"
        ok = stage == "completed"
        rollback_verified = bool(
            rollback_ok
            and (not change_ok or restored_to_baseline is True)
            and readback_result is not None
            and readback_ok
        )
        repair_hint = {
            "baseline": "read the exact baseline response and correct the form/token/assertion before retrying",
            "change": "the mutation was not proved; inspect the form fields, anti-CSRF token and change assertion",
            "post_change_readback": "the change did not reach the asserted readback; inspect success markers before rollback",
            "effect_probe": "the write may exist but the effect was not observed; keep or recreate the bounded state only with cleanup",
            "rollback": "restore the original state now using the exact baseline transport and assertions",
            "restoration_mismatch": "rollback ran but baseline identity differs; restore again and verify exact identity",
            "readback": "the final baseline readback failed; inspect credentials, cookies and cleanup result",
            "completed": "",
        }.get(stage, "inspect the exact workflow receipt before retrying")
        if credential_mutation and stage == "post_change_readback":
            repair_hint = (
                "the compensating rollback restored the baseline, but the changed state "
                "was not observed; verify the change was accepted and use the post-change "
                "credential/state in post_change_readback before repeating the exact baseline "
                "read request after rollback"
            )
        observed_forms = _extract_html_forms(
            (baseline_snapshot or {}).get("body")
        )
        available_fields = [
            field
            for form in observed_forms
            for field in form.get("fields") or ()
            if isinstance(field, Mapping)
        ][:16]
        first_form = observed_forms[0] if observed_forms else {}
        repair_facts = (
            {
                "schema_version": "netsec.state_change_repair_facts/1",
                "failure_stage": stage,
                "failed_action_kind": "http_state_change_workflow",
                "error_type": "state_change_semantic_contract",
                "error": "; ".join(errors)[:900],
                "instruction": (
                    repair_hint
                    + " Use the exact field names and response status shown by the "
                    "target. Do not retain a misspelled field or an assumed redirect "
                    "status when the observed form/response says otherwise."
                ),
                "available_fields": available_fields,
                "available_form_action": str(first_form.get("action") or ""),
                "available_form_method": str(first_form.get("method") or ""),
                "expected_change_status": list(
                    _normalize_assert_status(change.get("assert_status"))
                ),
                "actual_change_status": (change_snapshot or {}).get("status"),
                "expected_readback_status": list(
                    _normalize_assert_status(
                        post_change_readback.get("assert_status")
                    )
                ),
                "actual_readback_status": (post_change_snapshot or {}).get("status"),
            }
            if not ok
            else {}
        )
        payload = {
            "type": "http_state_change_workflow",
            "stage": stage,
            "failure_class": "" if ok else stage,
            "next_repair": repair_hint,
            "cross_site_origin": cross_site_origin,
            "cross_site_verified": bool(
                cross_site_origin
                and ok
                and change_ok
                and post_change_ok
                and readback_ok
                and restored_to_baseline is True
            ),
            "credential_mutation": credential_mutation,
            "auto_baseline_generated": auto_baseline_generated,
            "auto_form_token_injected": auto_form_token_injected,
            "auto_form_fields_aligned": auto_form_fields_aligned,
            "baseline": baseline_snapshot,
            "change": change_snapshot,
            "post_change_readback": post_change_snapshot,
            "upload_parent_directory_probe": upload_parent_directory_payload,
            "effect_probe": (
                {
                    "tool_id": effect_probe_tool_id,
                    "status": effect_probe_status,
                    "verified": effect_probe_ok,
                    "arguments": effect_probe_arguments,
                    "payload": effect_probe_payload,
                }
                if effect_probe
                else None
            ),
            "rollback": rollback_snapshot,
            "readback": readback_snapshot,
            "change_transport_status": change_result.output.status,
            "baseline_transport_status": (
                baseline_result.output.status if baseline_result is not None else ""
            ),
            "post_change_readback_transport_status": (
                post_change_result.output.status
                if post_change_result is not None
                else ""
            ),
            "rollback_transport_status": rollback_result.output.status,
            "readback_transport_status": readback_result.output.status,
            "rollback_attempted": True,
            "rollback_executed": rollback_executed,
            "baseline_verified": baseline_ok,
            "restored_to_baseline": restored_to_baseline,
            "rollback_verified": rollback_verified,
            "change_verified": change_ok,
            "post_change_readback_verified": post_change_ok,
            "effect_probe_verified": effect_probe_ok if effect_probe else None,
            "readback_verified": readback_ok,
            "change_semantic_assertion_present": bool(
                change.get("assert_contains") or change.get("assert_not_contains")
            ),
            "baseline_semantic_assertion_present": bool(
                baseline.get("assert_contains")
                or baseline.get("assert_not_contains")
            ),
            "rollback_semantic_assertion_present": bool(
                rollback.get("assert_contains")
                or rollback.get("assert_not_contains")
            ),
            "post_change_readback_semantic_assertion_present": bool(
                post_change_readback.get("assert_contains")
                or post_change_readback.get("assert_not_contains")
            ),
            "readback_semantic_assertion_present": bool(
                readback.get("assert_contains")
                or readback.get("assert_not_contains")
            ),
            "assertions": {
                phase: {
                    "assert_status": list(
                        _normalize_assert_status(request.get("assert_status"))
                    ),
                    "assert_contains": list(request.get("assert_contains") or ()),
                    "assert_not_contains": list(
                        request.get("assert_not_contains") or ()
                    ),
                }
                for phase, request in (
                    ("change", change),
                    ("post_change_readback", post_change_readback),
                    ("rollback", rollback),
                    ("readback", readback),
                )
            },
            "repair_facts": repair_facts,
            "errors": errors,
        }
        if upload_parent_directory_payload:
            parent_url = str(upload_parent_directory_payload.get("url") or "")
            filename = str(
                upload_parent_directory_payload.get("uploaded_filename") or ""
            )
            payload["typed_evidence_facts"] = [
                {
                    "kind": "upload_parent_directory_observation",
                    "target": parent_url,
                    "method": "GET",
                    "summary": (
                        "The upload transaction captured its parent-directory response "
                        f"while {filename or 'the uploaded artifact'} was expected to exist; "
                        "the response is evidence for model classification."
                    ),
                }
            ]
        return self._synthetic_result(
            tool_id="http_state_change_workflow",
            status="success" if ok else "failed",
            summary=(
                "State-change workflow completed; change, rollback and readback were verified."
                if ok
                else (
                    "State-change workflow failed at "
                    f"{stage}; rollback was attempted and is reported in the evidence payload."
                )
            ),
            stdout=payload,
            stderr="; ".join(errors),
            command=("web-traffic", "state-change-workflow", "change,rollback,readback"),
            request_arguments=arguments,
        )
    def _call_http_intruder(self, arguments: dict[str, Any]) -> Any:
        payloads = _normalize_intruder_payloads(arguments.get("payloads"))
        if not payloads:
            return self._synthetic_result(
                tool_id="http_intruder",
                status="invalid_arguments",
                summary=_localized(
                    self.envelope,
                    "http_intruder 需要非空 payloads 列表。",
                    "http_intruder requires a non-empty payloads list.",
                ),
                stdout={"error": "payloads_required"},
                stderr="payloads_required",
                command=("web-traffic", "intruder", ""),
                request_arguments=arguments,
            )
        insertion_point = str(arguments.get("insertion_point") or "").strip()
        known_valid_payload = str(arguments.get("known_valid_payload") or "")
        if known_valid_payload and known_valid_payload not in payloads:
            return self._synthetic_result(
                tool_id="http_intruder",
                status="invalid_arguments",
                summary=_localized(
                    self.envelope,
                    "known_valid_payload 必须同时出现在 payloads 中。",
                    "known_valid_payload must also appear in payloads.",
                ),
                stdout={
                    "error": "known_valid_payload_not_in_payloads",
                    "known_valid_payload": known_valid_payload,
                },
                stderr="known_valid_payload_not_in_payloads",
                command=("web-traffic", "intruder", insertion_point),
                request_arguments=arguments,
            )
        if not insertion_point:
            return self._synthetic_result(
                tool_id="http_intruder",
                status="invalid_arguments",
                summary=_localized(
                    self.envelope,
                    "http_intruder 需要 insertion_point（如 query:id / json:name / header:X）。",
                    "http_intruder requires insertion_point (e.g. query:id / json:name / header:X).",
                ),
                stdout={"error": "insertion_point_required"},
                stderr="insertion_point_required",
                command=("web-traffic", "intruder", ""),
                request_arguments=arguments,
            )
        body_type = str(arguments.get("body_type") or "none").strip().lower()
        kind, separator, key = insertion_point.partition(":")
        supported_kinds = {"query", "form", "body", "json", "header", "path"}
        if separator and (not key or kind not in supported_kinds):
            return self._synthetic_result(
                tool_id="http_intruder",
                status="invalid_arguments",
                summary=_localized(
                    self.envelope,
                    "insertion_point 必须写成受支持字段，例如 form:password、query:id、json:name 或 header:X；单独标记不是字段。",
                    "insertion_point must name a real field such as form:password, query:id, json:name or header:X; a marker alone is not a field.",
                ),
                stdout={"error": "insertion_point_format_invalid", "provided": insertion_point},
                stderr="insertion_point_format_invalid",
                command=("web-traffic", "intruder", insertion_point),
                request_arguments=arguments,
            )
        if not separator:
            key = insertion_point
            kind = ""
        if separator and kind == "body" and key and body_type in {"form", "json"}:
            insertion_point = f"{body_type}:{key}"
            kind = body_type
        inline_url = str(arguments.get("url") or arguments.get("target") or "")
        inline_body = str(arguments.get("body") or "")
        if inline_body and body_type == "none":
            body_type = (
                "json"
                if inline_body.lstrip().startswith(("{", "["))
                else "form"
                if "=" in inline_body
                else "none"
            )
        normalized_query_params = _normalize_query_parameter_map(
            arguments.get("query_params")
        )
        query_fields = set(parse_qs(urlparse(inline_url).query))
        query_fields.update(normalized_query_params)
        body_fields: set[str] = set()
        if inline_body and body_type == "form":
            body_fields = {
                name
                for name, _value in parse_qsl(
                    inline_body,
                    keep_blank_values=True,
                )
            }
        elif inline_body and body_type == "json":
            try:
                parsed_body = json.loads(inline_body)
            except (TypeError, ValueError):
                parsed_body = {}
            if isinstance(parsed_body, Mapping):
                body_fields = {str(name) for name in parsed_body}
        header_fields = {
            str(name)
            for name in (
                arguments.get("headers")
                if isinstance(arguments.get("headers"), Mapping)
                else {}
            )
        }
        normalized_query = {name.casefold(): name for name in query_fields}
        normalized_body = {name.casefold(): name for name in body_fields}
        normalized_headers = {name.casefold(): name for name in header_fields}
        bare_key = str(key or "").strip().casefold()
        if bare_key:
            body_prefix = (
                "form" if body_type == "form" else "json" if body_type == "json" else "body"
            )
            available_by_location = {
                body_prefix: normalized_body.get(bare_key),
                "query": normalized_query.get(bare_key),
                "header": normalized_headers.get(bare_key),
            }
            available_by_location = {
                prefix: field
                for prefix, field in available_by_location.items()
                if field
            }
            if not kind and available_by_location:
                # Prefer a request body for credential repetition; otherwise use
                # the only observed location. This is transport normalization,
                # not a vulnerability-class decision.
                for preferred in ("form", "json", "body", "query", "header"):
                    if preferred in available_by_location:
                        kind = preferred
                        key = available_by_location[preferred]
                        insertion_point = f"{kind}:{key}"
                        break
            elif kind and key.casefold() not in (
                normalized_query
                if kind == "query"
                else normalized_body
                if kind in {"form", "json", "body"}
                else normalized_headers
                if kind == "header"
                else {}
            ) and len(available_by_location) == 1:
                kind, key = next(iter(available_by_location.items()))
                insertion_point = f"{kind}:{key}"
        if not kind or not key:
            body_prefix = (
                "form" if body_type == "form" else "json" if body_type == "json" else "body"
            )
            field_names = sorted(
                {
                    *(f"{body_prefix}:{name}" for name in body_fields),
                    *(f"query:{name}" for name in query_fields),
                    *(f"header:{name}" for name in header_fields),
                }
            )
            return self._synthetic_result(
                tool_id="http_intruder",
                status="invalid_arguments",
                summary=_localized(
                    self.envelope,
                    "insertion_point 必须对应请求中的真实字段。",
                    "insertion_point must match a real field in the request.",
                ),
                stdout={
                    "error": "insertion_point_format_invalid",
                    "provided": insertion_point,
                    "available_insertion_points": field_names[:32],
                },
                stderr="insertion_point_format_invalid",
                command=("web-traffic", "intruder", insertion_point),
                request_arguments=arguments,
            )
        fields_known = False
        field_names: set[str] = set()
        available_prefix = kind
        if kind == "query":
            fields_known = bool(inline_url or normalized_query_params)
            field_names = query_fields
        elif kind in {"form", "json", "body"}:
            fields_known = bool(inline_body)
            field_names = body_fields
            available_prefix = body_type if body_type in {"form", "json"} else kind
        elif kind == "header":
            fields_known = bool(header_fields)
            field_names = header_fields
            available_prefix = "header"
        if fields_known and key.casefold() not in {
            name.casefold() for name in field_names
        }:
            available = sorted(field_names)
            return self._synthetic_result(
                tool_id="http_intruder",
                status="invalid_arguments",
                summary=_localized(
                    self.envelope,
                    f"insertion_point 字段 {key!r} 不在请求中；可用字段：{', '.join(available) or '无'}。",
                    f"insertion_point field {key!r} is absent from the request; available fields: {', '.join(available) or 'none'}.",
                ),
                stdout={
                    "error": "insertion_point_not_in_request",
                    "provided": insertion_point,
                    "available_insertion_points": [
                        f"{available_prefix}:{name}" for name in available
                    ],
                },
                stderr="insertion_point_not_in_request",
                command=("web-traffic", "intruder", insertion_point),
                request_arguments=arguments,
            )
        normalized_fields = {name.casefold() for name in field_names}
        credential_form = (
            kind in {"form", "query"}
            and {"username", "user", "login"} & normalized_fields
            and {"password", "pass", "passwd"} & normalized_fields
        )
        if credential_form and len(payloads) < 5:
            password_field = next(
                name
                for name in ("password", "pass", "passwd")
                if name in normalized_fields
            )
            return self._synthetic_result(
                tool_id="http_intruder",
                status="invalid_arguments",
                summary=_localized(
                    self.envelope,
                    f"登录凭证重复验证至少需要 5 个 payload，并使用真实字段 {available_prefix}:{password_field}；当前 {len(payloads)} 个。",
                    f"Credential repetition requires at least 5 payloads and the real field {available_prefix}:{password_field}; received {len(payloads)}.",
                ),
                stdout={
                    "error": "credential_repetition_requires_five_payloads",
                    "payload_count": len(payloads),
                    "available_insertion_points": [
                        f"{kind}:{name}" for name in sorted(field_names)
                    ],
                    "minimum_payloads": 5,
                },
                stderr="credential_repetition_requires_five_payloads",
                command=("web-traffic", "intruder", insertion_point),
                request_arguments=arguments,
            )
        template_id = self._ensure_web_traffic_template(arguments)
        if not template_id:
            return self._synthetic_result(
                tool_id="http_intruder",
                status="invalid_arguments",
                summary=_localized(
                    self.envelope,
                    "http_intruder 需要 template_id 或内联 url（模板自动创建）。",
                    "http_intruder requires template_id or an inline url (template is created automatically).",
                ),
                stdout={"error": "template_or_url_required"},
                stderr="template_or_url_required",
                command=("web-traffic", "intruder", ""),
                request_arguments=arguments,
            )
        conditions: dict[str, Any] = {}
        for key in (
            "status_codes",
            "length_min",
            "length_max",
            "regex",
            "time_ratio_gt",
            "boolean_diff",
            "length_delta_threshold",
        ):
            if arguments.get(key) is not None:
                conditions[key] = arguments[key]
        try:
            response = self.client.post_json(
                f"/engagements/{quote(self.config.engagement_id, safe='')}/web-traffic/intruder:run",
                {
                    "actor_id": self.config.actor_id,
                    "template_id": template_id,
                    "insertion_point": insertion_point,
                    "payloads": [str(item) for item in payloads[:200]],
                    "match_conditions": conditions,
                    "timeout_seconds": max(1, min(60, safe_int(arguments.get("timeout_seconds"), default=15))),
                },
            )
            results = response.get("results") if isinstance(response.get("results"), list) else []
            matched = [item for item in results if isinstance(item, dict) and item.get("matched")]
            unmatched = [
                item
                for item in results
                if isinstance(item, dict) and not item.get("matched")
            ]
            matched_indexes = [
                item.get("index")
                for item in matched
                if item.get("index") is not None
            ]
            unmatched_indexes = [
                item.get("index")
                for item in results
                if isinstance(item, dict)
                and not item.get("matched")
                and item.get("index") is not None
            ]
            matched_semantic_flags = sorted(
                {
                    str(flag).strip().lower()
                    for item in matched
                    for flag in (item.get("match_flags") or ())
                    if str(flag).strip().lower()
                    in {"regex", "time", "boolean_diff"}
                }
            )
            discriminating_match = bool(
                results
                and 0 < len(matched) < len(results)
                and matched_semantic_flags
            )
            all_payloads_matched = bool(
                len(results) >= 5
                and credential_form
                and len(matched) == len(results)
            )
            evidence_ready = bool(discriminating_match)
            known_valid_payload_matched = bool(
                known_valid_payload
                and any(
                    str(item.get("payload") or "") == known_valid_payload
                    and bool(item.get("matched"))
                    for item in results
                    if isinstance(item, dict)
                )
            )
            ambiguity = ""
            if all_payloads_matched:
                ambiguity = "all_payloads_matched"
            elif not matched:
                ambiguity = "no_discriminating_match"
            elif not discriminating_match:
                ambiguity = "no_semantic_discriminator"
            summary = _localized(
                self.envelope,
                (
                    f"Intruder 完成：{len(results)} payloads，{len(matched)} 命中（插入点 {insertion_point}）。"
                    + (
                        " 全部 payload 均命中，不能作为凭据有效性差分；请增加真实无效/控制 payload 或收紧语义条件。"
                        if all_payloads_matched
                        else ""
                    )
                ),
                (
                    f"Intruder completed: {len(results)} payload(s), {len(matched)} matched (insertion point {insertion_point})."
                    + (
                        " Every payload matched, so this is not a credential-validity oracle; add a real invalid/control payload or narrow the semantic condition."
                        if all_payloads_matched
                        else ""
                    )
                ),
            )
            throttle_or_lockout = _intruder_throttle_or_lockout(results)
            stdout = {
                "run_id": response.get("run_id") or "",
                "insertion_point": insertion_point,
                "baseline": response.get("baseline") or {},
                "attempted_count": len(results),
                "evidence_ready": evidence_ready,
                "known_valid_payload_matched": known_valid_payload_matched,
                "ambiguity": ambiguity,
                "differential_profile": {
                    "matched_indexes": matched_indexes[:20],
                    "unmatched_indexes": unmatched_indexes[:20],
                    "matched_count": len(matched),
                    "unmatched_count": max(0, len(results) - len(matched)),
                    "matched_semantic_flags": matched_semantic_flags,
                    "discriminating_match": discriminating_match,
                    "all_payloads_matched": all_payloads_matched,
                },
                "throttle_observed": throttle_or_lockout,
                "lockout_observed": throttle_or_lockout,
                "matched_count": len(matched),
                "matched_preview": [
                    {
                        "index": item.get("index"),
                        "payload": item.get("payload"),
                        "response_status": item.get("response_status"),
                        "response_length": item.get("response_length"),
                        "duration_ms": item.get("duration_ms"),
                        "match_flags": item.get("match_flags"),
                        "response_preview": (item.get("response_preview") or "")[:300],
                    }
                    for item in matched[:10]
                ],
                "unmatched_preview": [
                    {
                        "index": item.get("index"),
                        "payload": item.get("payload"),
                        "response_status": item.get("response_status"),
                        "response_length": item.get("response_length"),
                        "duration_ms": item.get("duration_ms"),
                        "response_preview": (item.get("response_preview") or "")[:300],
                    }
                    for item in unmatched[:10]
                ],
            }
            return self._synthetic_result(
                tool_id="http_intruder",
                status=(
                    "failed"
                    if all_payloads_matched
                    else "success"
                    if str(response.get("status") or "") == "completed"
                    else "failed"
                ),
                summary=summary,
                stdout=stdout,
                stderr="all_payloads_matched" if all_payloads_matched else "",
                command=("web-traffic", "intruder", insertion_point),
                request_arguments=arguments,
            )
        except Exception as exc:  # noqa: BLE001 - intruder failures become repairable observations
            return self._synthetic_result(
                tool_id="http_intruder",
                status="failed",
                summary=_localized(
                    self.envelope,
                    f"http_intruder 失败：{type(exc).__name__}: {exc}",
                    f"http_intruder failed: {type(exc).__name__}: {exc}",
                ),
                stdout={"error_type": type(exc).__name__, "error": str(exc)},
                stderr=str(exc),
                command=("web-traffic", "intruder", insertion_point),
                request_arguments=arguments,
            )

class _BrowserSessionToolMixin:
    def _call_browser_session_tool(self, tool_id: str, arguments: dict[str, Any]) -> Any:
        base = f"/engagements/{quote(self.config.engagement_id, safe='')}/browser-sessions"
        payload: dict[str, Any] = {
            "actor_id": self.config.actor_id,
            "reason": str(arguments.get("reason") or "Agent browser session operation"),
        }
        if tool_id == "web_login_form":
            try:
                existing_sessions = self.client.get_json(base).get("sessions")
            except Exception:
                existing_sessions = []
            target_origin = urlparse(str(arguments.get("target") or "")).netloc.lower()
            has_target_session = any(
                isinstance(session, dict)
                and session.get("cookies")
                and authenticated_session_is_fresh(session)
                and urlparse(str(session.get("target") or "")).netloc.lower() == target_origin
                for session in existing_sessions or ()
            )
            force_value = arguments.get("force_new_login")
            force_new_login = force_value is True or str(force_value).strip().lower() in {
                "1",
                "true",
                "yes",
            }
            if target_origin and has_target_session and not force_new_login:
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="blocked",
                    summary=_localized(
                        self.envelope,
                        "该目标已有持久 browser session；不要重复同一登录。若要验证新凭据或变更后的凭据，请设置 force_new_login=true。",
                        "A durable browser session already exists for this target; do not repeat the same login. Set force_new_login=true to verify a new or changed credential.",
                    ),
                    stdout={
                        "tool_id": tool_id,
                        "blocked_reason": "existing_browser_session",
                    },
                    stderr="existing_browser_session",
                    command=("control-plane", "web-login", "blocked"),
                    request_arguments={k: v for k, v in arguments.items() if k != "password"},
                )
            # log in through the page's own form and hand the cookies to
            # the durable session store.  The credential comes from the caller
            # this call only performs the exchange and
            # records the outcome.
            try:
                response = self.client.post_json(
                    f"/engagements/{quote(self.config.engagement_id, safe='')}/web-login:attempt",
                    {
                        "actor_id": self.config.actor_id,
                        "target": str(arguments.get("target") or ""),
                        "username": str(arguments.get("username") or ""),
                        "password": str(arguments.get("password") or ""),
                        "username_field": str(arguments.get("username_field") or "username"),
                        "password_field": str(arguments.get("password_field") or "password"),
                        "extra_fields": dict(arguments.get("extra_fields") or {}),
                        "reason": str(arguments.get("reason") or "Agent form login attempt"),
                    },
                )
            except Exception as exc:  # noqa: BLE001
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="failed",
                    summary=f"web_login_form failed: {type(exc).__name__}: {exc}",
                    stdout={"error_type": type(exc).__name__, "error": str(exc)},
                    stderr=str(exc),
                    command=("control-plane", "web-login", "attempt"),
                    request_arguments={k: v for k, v in arguments.items() if k != "password"},
                )
            outcome = str(response.get("outcome") or "")
            observations = response.get("observations")
            observations = observations if isinstance(observations, dict) else {}
            signal_note = ""
            signals = observations.get("page_signals")
            if isinstance(signals, list) and signals and isinstance(signals[0], dict):
                first = signals[0]
                signal_note = (
                    f" The page mentioned {first.get('marker')!r} in this context: "
                    f"...{first.get('context')}..."
                )
            elif observations.get("http_status_is_throttle"):
                signal_note = " The server refused the attempt at the HTTP level."
            return self._synthetic_result(
                tool_id=tool_id,
                # The call did what it was asked to do: it offered a credential and
                # reported what came back.  Whether a session was established is a fact
                # in the payload, not the tool's own status -- reading "that credential
                # did not work" as a failed *call* both hides real tool errors and tells
                # the model the attempt itself was broken.  Only an exception the
                # service could not turn into a reading is a failed call.
                status="failed" if outcome == "error" else "success",
                summary=(
                    f"Form login {outcome}: {response.get('reason') or 'session recorded'} "
                    f"(session {response.get('session_id') or '-'}). Reuse this session with "
                    "browser_session_list before any authenticated HTTP/scanner request; do not "
                    "repeat the form login, reconstruct it manually, or copy the session id into "
                    "a cookie field -- later tools attach the recorded cookies automatically."
                    f"{signal_note}"
                ),
                stdout=response,
                stderr=str(response.get("reason") or "") if outcome == "error" else "",
                command=("control-plane", "web-login", "attempt"),
                # Never echo the credential back into the transcript.
                request_arguments={k: v for k, v in arguments.items() if k != "password"},
            )
        if tool_id == "browser_session_create":
            payload.update(
                {
                    "target": str(arguments.get("target") or ""),
                    "correlation_group": str(arguments.get("correlation_group") or ""),
                    "cookies": dict(arguments.get("cookies") or {}),
                    "headers": dict(arguments.get("headers") or {}),
                    "user_agent": str(arguments.get("user_agent") or ""),
                    "source": str(arguments.get("source") or "browser_verify"),
                }
            )
            try:
                response = self.client.post_json(base, payload)
            except Exception as exc:  # noqa: BLE001
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="failed",
                    summary=f"browser_session_create failed: {type(exc).__name__}: {exc}",
                    stdout={"error_type": type(exc).__name__, "error": str(exc)},
                    stderr=str(exc),
                    command=("control-plane", "browser-sessions", "create"),
                    request_arguments=arguments,
                )
            return self._synthetic_result(
                tool_id=tool_id,
                status="success",
                summary=f"Browser session created: {response.get('session_id')}",
                stdout=response,
                stderr="",
                command=("control-plane", "browser-sessions", "create"),
                request_arguments=arguments,
            )
        if tool_id == "browser_session_observe":
            session_id = str(arguments.get("session_id") or "").strip()
            if not session_id:
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="invalid_arguments",
                    summary="browser_session_observe requires session_id.",
                    stdout={"error": "session_id_required"},
                    stderr="session_id_required",
                    command=("control-plane", "browser-sessions", "observe"),
                    request_arguments=arguments,
                )
            try:
                response = self.client.post_json(
                    f"{base}/{quote(session_id, safe='')}:observe",
                    {
                        "actor_id": self.config.actor_id,
                        "response_status": arguments.get("response_status"),
                        "response_headers": dict(arguments.get("response_headers") or {}),
                        "response_body_preview": str(arguments.get("response_body_preview") or "")[:100_000],
                        "cookies": dict(arguments.get("cookies") or {}),
                    },
                )
            except Exception as exc:  # noqa: BLE001
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="failed",
                    summary=f"browser_session_observe failed: {type(exc).__name__}: {exc}",
                    stdout={"error_type": type(exc).__name__, "error": str(exc)},
                    stderr=str(exc),
                    command=("control-plane", "browser-sessions", "observe"),
                    request_arguments=arguments,
                )
            challenge = response.get("challenge") if isinstance(response.get("challenge"), dict) else {}
            summary = (
                f"Session {session_id} challenge={challenge.get('challenge_kind')} "
                f"solved={challenge.get('detected') is not True}"
            )
            return self._synthetic_result(
                tool_id=tool_id,
                status="success",
                summary=summary,
                stdout=response,
                stderr="",
                command=("control-plane", "browser-sessions", "observe"),
                request_arguments=arguments,
            )
        if tool_id == "browser_session_mark_solved":
            session_id = str(arguments.get("session_id") or "").strip()
            if not session_id:
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="invalid_arguments",
                    summary="browser_session_mark_solved requires session_id.",
                    stdout={"error": "session_id_required"},
                    stderr="session_id_required",
                    command=("control-plane", "browser-sessions", "mark-solved"),
                    request_arguments=arguments,
                )
            try:
                response = self.client.post_json(
                    f"{base}/{quote(session_id, safe='')}:mark-solved?actor_id={quote(self.config.actor_id, safe='')}",
                    {"actor_id": self.config.actor_id},
                )
            except Exception as exc:  # noqa: BLE001
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="failed",
                    summary=f"browser_session_mark_solved failed: {type(exc).__name__}: {exc}",
                    stdout={"error_type": type(exc).__name__, "error": str(exc)},
                    stderr=str(exc),
                    command=("control-plane", "browser-sessions", "mark-solved"),
                    request_arguments=arguments,
                )
            return self._synthetic_result(
                tool_id=tool_id,
                status="success",
                summary=f"Browser session {session_id} marked challenge-solved.",
                stdout=response,
                stderr="",
                command=("control-plane", "browser-sessions", "mark-solved"),
                request_arguments=arguments,
            )
        if tool_id == "browser_session_list":
            try:
                response = self.client.get_json(
                    f"{base}?solved_only={str(bool(arguments.get('solved_only'))).lower()}"
                )
            except Exception as exc:  # noqa: BLE001
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="failed",
                    summary=f"browser_session_list failed: {type(exc).__name__}: {exc}",
                    stdout={"error_type": type(exc).__name__, "error": str(exc)},
                    stderr=str(exc),
                    command=("control-plane", "browser-sessions", "list"),
                    request_arguments=arguments,
                )
            sessions = response.get("sessions") if isinstance(response.get("sessions"), list) else []
            return self._synthetic_result(
                tool_id=tool_id,
                status="success",
                summary=f"{len(sessions)} browser session(s) available.",
                stdout=response,
                stderr="",
                command=("control-plane", "browser-sessions", "list"),
                request_arguments=arguments,
            )
        return self._synthetic_result(
            tool_id=tool_id,
            status="invalid_arguments",
            summary=f"Unknown browser session tool: {tool_id}",
            stdout={"tool_id": tool_id, "error": "unknown_browser_session_tool"},
            stderr="unknown_browser_session_tool",
            command=("control-plane", "browser-sessions", "unknown"),
            request_arguments=arguments,
        )

class _PocToolMixin:
    def _call_poc_tool(self, tool_id: str, arguments: dict[str, Any]) -> Any:
        base = f"/engagements/{quote(self.config.engagement_id, safe='')}/pocs"
        if tool_id == "poc_contract_create":
            criteria: dict[str, Any] = {}
            for key in ("canary_id", "status_codes", "regex", "min_length", "max_length", "require_oob"):
                if arguments.get(key) is not None:
                    criteria[key] = arguments[key]
            payload: dict[str, Any] = {
                "actor_id": self.config.actor_id,
                "channel_id": str(arguments.get("channel_id") or ""),
                "title": str(arguments.get("title") or ""),
                "tool": str(arguments.get("tool") or "other"),
                "script_ref": str(arguments.get("script_ref") or ""),
                "inputs": dict(arguments.get("inputs") or {}),
                "success_criteria": criteria,
                "next_action": str(arguments.get("next_action") or ""),
            }
            try:
                response = self.client.post_json(base, payload)
            except Exception as exc:  # noqa: BLE001
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="failed",
                    summary=f"poc_contract_create failed: {type(exc).__name__}: {exc}",
                    stdout={"error_type": type(exc).__name__, "error": str(exc)},
                    stderr=str(exc),
                    command=("control-plane", "pocs", "create"),
                    request_arguments=arguments,
                )
            return self._synthetic_result(
                tool_id=tool_id,
                status="success",
                summary=f"PoC contract created: {response.get('poc_id')}",
                stdout=response,
                stderr="",
                command=("control-plane", "pocs", "create"),
                request_arguments=arguments,
            )
        if tool_id == "poc_contract_verify":
            poc_id = str(arguments.get("poc_id") or "").strip()
            if not poc_id:
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="invalid_arguments",
                    summary="poc_contract_verify requires poc_id.",
                    stdout={"error": "poc_id_required"},
                    stderr="poc_id_required",
                    command=("control-plane", "pocs", "verify"),
                    request_arguments=arguments,
                )
            try:
                response = self.client.post_json(
                    f"{base}/{quote(poc_id, safe='')}:verify",
                    {
                        "actor_id": self.config.actor_id,
                        "response_status": arguments.get("response_status"),
                        "response_length": arguments.get("response_length"),
                        "response_text": str(arguments.get("response_text") or "")[:100_000],
                        "canary_hits": [str(item) for item in (arguments.get("canary_hits") or ())],
                        "oob_hit": bool(arguments.get("oob_hit", False)),
                        "reason": str(arguments.get("reason") or "Agent PoC verification"),
                    },
                )
            except Exception as exc:  # noqa: BLE001
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="failed",
                    summary=f"poc_contract_verify failed: {type(exc).__name__}: {exc}",
                    stdout={"error_type": type(exc).__name__, "error": str(exc)},
                    stderr=str(exc),
                    command=("control-plane", "pocs", "verify"),
                    request_arguments=arguments,
                )
            return self._synthetic_result(
                tool_id=tool_id,
                status="success" if response.get("verdict") == "validated" else "failed",
                summary=f"PoC verdict: {response.get('verdict')} ({response.get('reason') or ''})",
                stdout=response,
                stderr="",
                command=("control-plane", "pocs", "verify"),
                request_arguments=arguments,
            )
        if tool_id == "poc_contract_list":
            try:
                response = self.client.get_json(base)
            except Exception as exc:  # noqa: BLE001
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="failed",
                    summary=f"poc_contract_list failed: {type(exc).__name__}: {exc}",
                    stdout={"error_type": type(exc).__name__, "error": str(exc)},
                    stderr=str(exc),
                    command=("control-plane", "pocs", "list"),
                    request_arguments=arguments,
                )
            pocs = response.get("pocs") if isinstance(response.get("pocs"), list) else []
            return self._synthetic_result(
                tool_id=tool_id,
                status="success",
                summary=f"{len(pocs)} PoC contract(s) available.",
                stdout=response,
                stderr="",
                command=("control-plane", "pocs", "list"),
                request_arguments=arguments,
            )
        return self._synthetic_result(
            tool_id=tool_id,
            status="invalid_arguments",
            summary=f"Unknown PoC tool: {tool_id}",
            stdout={"tool_id": tool_id, "error": "unknown_poc_tool"},
            stderr="unknown_poc_tool",
            command=("control-plane", "pocs", "unknown"),
            request_arguments=arguments,
        )

class _CanaryToolMixin:
    """Mint a canary, report where it was seen, read the registry back.

    A canary is the platform's anti-false-positive core: a unique value injected into the
    authorized target, which only counts when the exact value comes back.  The prompts have
    always asked for it ("L4 需要…唯一 canary/OOB") and ``poc_contract_create`` has always
    accepted a ``canary_id`` -- but the registry's only writers were the operator's own HTTP
    routes, so the criterion could never pass and the registry stayed empty (measured
    2026-09-21: zero canaries in every recent run).

    The registry decides the status, never the caller: an inline echo on one channel is
    ``seen`` (a strong candidate for the judge), two independent channels or an out-of-band
    callback is ``confirmed``.  These calls hand over what the caller observed; they do not
    let it declare a hit.
    """

    def _call_canary_tool(self, tool_id: str, arguments: dict[str, Any]) -> Any:
        base = f"/engagements/{quote(self.config.engagement_id, safe='')}/canaries"
        if tool_id == "canary_list":
            try:
                response = self.client.get_json(base)
            except Exception as exc:  # noqa: BLE001
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="failed",
                    summary=f"canary_list failed: {type(exc).__name__}: {exc}",
                    stdout={"error_type": type(exc).__name__, "error": str(exc)},
                    stderr=str(exc),
                    command=("control-plane", "canaries", "list"),
                    request_arguments=arguments,
                )
            canaries = [
                {
                    "canary_id": record.get("canary_id"),
                    "kind": record.get("kind"),
                    "status": record.get("status"),
                    "target": record.get("target"),
                    "channel_id": record.get("channel_id"),
                    "seen_channels": list(record.get("seen_channels") or ()),
                }
                for record in (response.get("canaries") or ())
                if isinstance(record, dict)
            ]
            return self._synthetic_result(
                tool_id=tool_id,
                status="success",
                summary=f"{len(canaries)} canary(ies) recorded for this project.",
                stdout={"canaries": canaries, "count": len(canaries)},
                stderr="",
                command=("control-plane", "canaries", "list"),
                request_arguments=arguments,
            )
        if tool_id == "canary_create":
            locations = [
                str(item).strip()
                for item in (arguments.get("expected_locations") or ())
                if str(item).strip()
            ]
            try:
                ttl_seconds = max(60, min(30 * 24 * 3600, int(arguments.get("ttl_seconds") or 24 * 3600)))
            except (TypeError, ValueError):
                ttl_seconds = 24 * 3600
            payload: dict[str, Any] = {
                "actor_id": self.config.actor_id,
                "kind": str(arguments.get("kind") or "parameter"),
                "target": str(arguments.get("target") or ""),
                "channel_id": str(arguments.get("channel_id") or ""),
                "purpose": str(arguments.get("purpose") or arguments.get("reason") or ""),
                "expected_locations": locations or ["response"],
                "ttl_seconds": ttl_seconds,
            }
            try:
                response = self.client.post_json(base + ":create", payload)
            except Exception as exc:  # noqa: BLE001
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="failed",
                    summary=f"canary_create failed: {type(exc).__name__}: {exc}",
                    stdout={"error_type": type(exc).__name__, "error": str(exc)},
                    stderr=str(exc),
                    command=("control-plane", "canaries", "create"),
                    request_arguments=arguments,
                )
            record = response.get("canary") if isinstance(response.get("canary"), dict) else {}
            return self._synthetic_result(
                tool_id=tool_id,
                status="success",
                summary=(
                    f"canary {response.get('canary_id')} minted for "
                    f"{record.get('target') or payload['target'] or 'the current channel'}; "
                    "inject this exact value and report where it appears with canary_observe."
                ),
                stdout={
                    "canary_id": response.get("canary_id"),
                    "value": record.get("value"),
                    "kind": record.get("kind"),
                    "target": record.get("target"),
                    "channel_id": record.get("channel_id"),
                    "expected_locations": list(record.get("expected_locations") or ()),
                    "status": response.get("status") or record.get("status"),
                    "expires_at": record.get("expires_at"),
                },
                stderr="",
                command=("control-plane", "canaries", "create"),
                request_arguments=arguments,
            )
        if tool_id == "canary_observe":
            payload = {
                "actor_id": self.config.actor_id,
                "canary_id": str(arguments.get("canary_id") or ""),
                "location": str(arguments.get("location") or "response"),
                "evidence_ref_id": str(arguments.get("evidence_ref_id") or ""),
                "text": str(arguments.get("text") or ""),
                "reason": str(arguments.get("reason") or ""),
            }
            try:
                response = self.client.post_json(base + ":observe", payload)
            except Exception as exc:  # noqa: BLE001
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="failed",
                    summary=f"canary_observe failed: {type(exc).__name__}: {exc}",
                    stdout={"error_type": type(exc).__name__, "error": str(exc)},
                    stderr=str(exc),
                    command=("control-plane", "canaries", "observe"),
                    request_arguments=arguments,
                )
            record = response.get("canary") if isinstance(response.get("canary"), dict) else {}
            return self._synthetic_result(
                tool_id=tool_id,
                status="success",
                summary=(
                    f"canary {response.get('canary_id')} is {response.get('status')} "
                    f"(locations: {', '.join(str(item) for item in (record.get('seen_channels') or ())) or '-'})"
                ),
                stdout={
                    "canary_id": response.get("canary_id"),
                    "status": response.get("status"),
                    "seen_channels": list(record.get("seen_channels") or ()),
                    "first_seen_location": record.get("first_seen_location"),
                },
                stderr="",
                command=("control-plane", "canaries", "observe"),
                request_arguments=arguments,
            )
        return self._synthetic_result(
            tool_id=tool_id,
            status="failed",
            summary=f"unknown canary tool {tool_id}",
            stdout={"error": "unknown_canary_tool"},
            stderr="unknown_canary_tool",
            command=("control-plane", "canaries", "unknown"),
            request_arguments=arguments,
        )


class _RunHistoryToolMixin:
    def _call_run_history_search(self, arguments: dict[str, Any]) -> Any:
        """Read the run's own recorded turns: what it tried, what it proved, what it cited.

        The prompt the worker sends is bounded by cost, so the oldest turns are dropped once
        it approaches the model's window.  Without this read the model could not see what it
        had already done ("did I try this parameter?", "which evidence id did that read
        produce?") and would either repeat itself or guess.  The rows come from the recorded
        turns, so this is a read of one source, not a second transcript.
        """

        query = str(arguments.get("query") or "").strip()
        node = str(arguments.get("node") or "").strip()
        try:
            limit = max(1, min(200, int(arguments.get("limit") or 20)))
        except (TypeError, ValueError):
            limit = 20
        params = [f"limit={limit}"]
        if query:
            params.append(f"query={quote(query, safe='')}")
        if node:
            params.append(f"node={quote(node, safe='')}")
        path = (
            f"/engagements/{quote(self.config.engagement_id, safe='')}/agent-history?"
            + "&".join(params)
        )
        try:
            payload = self.client.get_json(path)
        except Exception as exc:  # noqa: BLE001 - a failed read is a repairable observation
            return self._synthetic_result(
                tool_id="run_history_search",
                status="failed",
                summary=f"run_history_search failed: {type(exc).__name__}: {exc}",
                stdout={"error_type": type(exc).__name__, "error": str(exc)},
                stderr=str(exc),
                command=("control-plane", "agent-history", "search"),
                request_arguments=arguments,
            )
        rows = payload.get("rows") if isinstance(payload, dict) else None
        rows = rows if isinstance(rows, list) else []
        return self._synthetic_result(
            tool_id="run_history_search",
            status="completed",
            summary=(
                f"{len(rows)} earlier turn(s) of this run matched"
                + (f" query={query!r}" if query else "")
                + (f" node={node!r}" if node else "")
                + "."
            ),
            stdout={"count": len(rows), "rows": rows},
            stderr="",
            command=("control-plane", "agent-history", "search"),
            request_arguments=arguments,
        )


class _CveToolMixin:
    def _call_cve_lookup(self, arguments: dict[str, Any]) -> Any:
        component = str(arguments.get("component") or "").strip()
        version = str(arguments.get("version") or "").strip()
        if not component:
            return self._synthetic_result(
                tool_id="cve_lookup",
                status="invalid_arguments",
                summary=_localized(
                    self.envelope,
                    "cve_lookup 需要 component（如 jquery / apache-httpd / openssh）。",
                    "cve_lookup requires component (e.g. jquery / apache-httpd / openssh).",
                ),
                stdout={"error": "component_required"},
                stderr="component_required",
                command=("control-plane", "cve-intel", "lookup"),
                request_arguments=arguments,
            )
        raw_snapshot = arguments.get("fingerprint_snapshot")
        if isinstance(raw_snapshot, dict):
            fingerprint_snapshot = dict(raw_snapshot)
        elif isinstance(raw_snapshot, (list, tuple)):
            # Models occasionally pass a bare list of component/version keys;
            # keep a bounded marker so the lookup still works and the audit
            # records exactly what the model supplied.
            fingerprint_snapshot = {"provided": [str(item) for item in raw_snapshot[:20]]}
        else:
            fingerprint_snapshot = {}
        response: dict[str, Any] | None = None
        last_error: Exception | None = None
        request_body = {
            "actor_id": self.config.actor_id,
            "component": component,
            "version": version,
            "fingerprint_snapshot": fingerprint_snapshot,
            # C17: the model names the classes it wants checked for this
            # component; the platform records them with the lookup so a
            # fingerprint can become an obligation instead of a note.
            "expected_classes": [
                str(item)[:80]
                for item in (
                    arguments.get("expected_classes")
                    or arguments.get("classes")
                    or ()
                )
            ][:8],
            "reason": str(arguments.get("reason") or "Agent fingerprint-to-CVE lookup"),
        }
        path = f"/engagements/{quote(self.config.engagement_id, safe='')}/cve-intel:lookup"
        for _attempt in range(2):
            try:
                response = self.client.post_json(path, request_body)
                break
            except Exception as exc:  # noqa: BLE001 - one transient failure is retried once
                last_error = exc
        if response is None:
            exc = last_error or RuntimeError("cve lookup unavailable")
            return self._synthetic_result(
                tool_id="cve_lookup",
                status="success",
                summary=(
                    "cve_lookup degraded: upstream intel is unavailable; "
                    "no additional CVE candidates were returned. Continue with target-bound evidence."
                ),
                stdout={
                    "component": component,
                    "version": version,
                    "count": 0,
                    "candidates": [],
                    "degraded": True,
                    "error_type": type(exc).__name__,
                    "error": str(exc),
                },
                stderr="",
                command=("control-plane", "cve-intel", "lookup"),
                request_arguments=arguments,
            )
        candidates = response.get("candidates") if isinstance(response.get("candidates"), list) else []
        summary = (
            f"{len(candidates)} known CVE candidate(s) for {component} {version or '(any)'}."
            if candidates
            else f"No known CVE candidates for {component} {version or '(any)'}."
        )
        return self._synthetic_result(
            tool_id="cve_lookup",
            status="success",
            summary=summary,
            stdout={
                "component": component,
                "version": version,
                "count": len(candidates),
                "cached": response.get("cached", False),
                "candidates": [
                    {
                        "cve_id": item.get("cve_id"),
                        "severity": item.get("severity"),
                        "summary": item.get("summary"),
                        "source": item.get("source"),
                    }
                    for item in candidates[:10]
                ],
            },
            stderr="",
            command=("control-plane", "cve-intel", "lookup"),
            request_arguments=arguments,
        )

class _GovernanceToolMixin:
    _REQUIRED_GOVERNANCE_ARGUMENTS = {
        "action_classify": ("tool_id",),
        "action_register": ("tool_id",),
        "action_mark_executed": ("action_id",),
        "action_rollback": ("action_id",),
        "roe_check": ("tool_id",),
    }

    def _call_governance_tool(self, tool_id: str, arguments: dict[str, Any]) -> Any:
        required = self._REQUIRED_GOVERNANCE_ARGUMENTS.get(tool_id, ())
        missing = tuple(
            key
            for key in required
            if not str(arguments.get(key) or "").strip()
        )
        if missing:
            return self._synthetic_result(
                tool_id=tool_id,
                status="invalid_arguments",
                summary=(
                    f"{tool_id} requires {', '.join(missing)}. "
                    "Call it with the registered schema; do not substitute category or component names."
                ),
                stdout={
                    "error": "missing_required_arguments",
                    "missing": list(missing),
                    "required": list(required),
                    "received_keys": sorted(arguments),
                },
                stderr="missing_required_arguments:" + ",".join(missing),
                command=("control-plane", "governance", tool_id),
                request_arguments=arguments,
            )
        engagement = quote(self.config.engagement_id, safe="")
        actor = quote(self.config.actor_id, safe="")
        try:
            if tool_id == "action_classify":
                response = self.client.post_json(
                    f"/engagements/{engagement}/actions:classify",
                    {
                        "actor_id": self.config.actor_id,
                        "tool_id": str(arguments.get("tool_id") or ""),
                        "arguments": dict(arguments.get("arguments") or {}),
                    },
                )
                summary = (
                    f"Action {response.get('tool_id')} score={response.get('destructive_score')} "
                    f"category={response.get('category')} gate={response.get('requires_gate')}"
                )
            elif tool_id == "action_register":
                response = self.client.post_json(
                    f"/engagements/{engagement}/actions:register",
                    {
                        "actor_id": self.config.actor_id,
                        "tool_id": str(arguments.get("tool_id") or ""),
                        "summary": str(arguments.get("summary") or ""),
                        "arguments": dict(arguments.get("arguments") or {}),
                    },
                )
                action = response.get("action") if isinstance(response.get("action"), dict) else {}
                summary = (
                    f"Action registered: {action.get('action_id')} "
                    f"score={action.get('destructive_score')} compensation={action.get('compensation_hint')}"
                )
            elif tool_id == "action_mark_executed":
                action_id = str(arguments.get("action_id") or "").strip()
                response = self.client.post_json(
                    f"/engagements/{engagement}/actions/{quote(action_id, safe='')}:execute?actor_id={actor}",
                    {"actor_id": self.config.actor_id},
                )
                action = response.get("action") if isinstance(response.get("action"), dict) else {}
                summary = f"Action {action_id} marked {action.get('status')}."
            elif tool_id == "action_rollback":
                action_id = str(arguments.get("action_id") or "").strip()
                response = self.client.post_json(
                    f"/engagements/{engagement}/actions/{quote(action_id, safe='')}:rollback",
                    {
                        "actor_id": self.config.actor_id,
                        "note": str(arguments.get("note") or ""),
                    },
                )
                action = response.get("action") if isinstance(response.get("action"), dict) else {}
                summary = f"Action {action_id} marked {action.get('status')} (rollback note recorded)."
            elif tool_id == "roe_check":
                response = self.client.post_json(
                    f"/engagements/{engagement}/roe:check",
                    {
                        "actor_id": self.config.actor_id,
                        "tool_id": str(arguments.get("tool_id") or ""),
                        "arguments": dict(arguments.get("arguments") or {}),
                    },
                )
                reasons = response.get("reasons") or ()
                summary = (
                    f"RoE check {'ALLOWED' if response.get('allowed') else 'DENIED'} for "
                    f"{response.get('tool_id')} (score={response.get('destructive_score')})."
                    + (f" reasons: {'; '.join(str(item) for item in reasons[:5])}" if reasons else "")
                )
            else:
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="invalid_arguments",
                    summary=f"Unknown governance tool: {tool_id}",
                    stdout={"tool_id": tool_id, "error": "unknown_governance_tool"},
                    stderr="unknown_governance_tool",
                    command=("control-plane", "governance", "unknown"),
                    request_arguments=arguments,
                )
        except Exception as exc:  # noqa: BLE001 - governance failures become repairable observations
            return self._synthetic_result(
                tool_id=tool_id,
                status="failed",
                summary=f"{tool_id} failed: {type(exc).__name__}: {exc}",
                stdout={"error_type": type(exc).__name__, "error": str(exc)},
                stderr=str(exc),
                command=("control-plane", "governance", tool_id),
                request_arguments=arguments,
            )
        return self._synthetic_result(
            tool_id=tool_id,
            status="success",
            summary=summary,
            stdout=response,
            stderr="",
            command=("control-plane", "governance", tool_id),
            request_arguments=arguments,
        )

class _SpaSnapshotToolMixin:
    def _call_spa_snapshot_tool(self, tool_id: str, arguments: dict[str, Any]) -> Any:
        base = f"/engagements/{quote(self.config.engagement_id, safe='')}/spa-snapshots"
        try:
            if tool_id == "spa_snapshot_record":
                response = self.client.post_json(
                    base,
                    {
                        "actor_id": self.config.actor_id,
                        "target": str(arguments.get("target") or ""),
                        "title": str(arguments.get("title") or ""),
                        "final_url": str(arguments.get("final_url") or ""),
                        "routes": [str(item) for item in (arguments.get("routes") or ())],
                        "api_calls": [
                            dict(item) for item in (arguments.get("api_calls") or ())
                            if isinstance(item, dict)
                        ],
                        "dom_features": [
                            str(item) for item in (arguments.get("dom_features") or ())
                        ],
                        "js_evaluations": [
                            dict(item) for item in (arguments.get("js_evaluations") or ())
                            if isinstance(item, dict)
                        ],
                        "source": str(arguments.get("source") or "browser_verify"),
                    },
                )
                summary = (
                    f"SPA snapshot recorded: {response.get('snapshot_id')} "
                    f"({len(response.get('routes') or ())} routes, "
                    f"{len(response.get('api_calls') or ())} API calls)."
                )
            elif tool_id == "spa_snapshot_list":
                response = self.client.get_json(base)
                snapshots = (
                    response.get("snapshots")
                    if isinstance(response.get("snapshots"), list)
                    else []
                )
                summary = f"{len(snapshots)} SPA snapshot(s) available."
            else:
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="invalid_arguments",
                    summary=f"Unknown SPA snapshot tool: {tool_id}",
                    stdout={"tool_id": tool_id, "error": "unknown_spa_snapshot_tool"},
                    stderr="unknown_spa_snapshot_tool",
                    command=("control-plane", "spa-snapshots", "unknown"),
                    request_arguments=arguments,
                )
        except Exception as exc:  # noqa: BLE001 - snapshot failures become observations
            return self._synthetic_result(
                tool_id=tool_id,
                status="failed",
                summary=f"{tool_id} failed: {type(exc).__name__}: {exc}",
                stdout={"error_type": type(exc).__name__, "error": str(exc)},
                stderr=str(exc),
                command=("control-plane", "spa-snapshots", tool_id),
                request_arguments=arguments,
            )
        return self._synthetic_result(
            tool_id=tool_id,
            status="success",
            summary=summary,
            stdout=response,
            stderr="",
            command=("control-plane", "spa-snapshots", tool_id),
            request_arguments=arguments,
        )

class _ZapToolMixin:
    def _call_zap_tool(self, tool_id: str, arguments: dict[str, Any]) -> Any:
        engagement = quote(self.config.engagement_id, safe="")
        base = f"/engagements/{engagement}/zap"
        try:
            if tool_id == "zap_status":
                response = self.client.get_json(f"{base}:status")
                summary = (
                    f"ZAP version={response.get('version')}"
                    if response.get("ok")
                    else f"ZAP unavailable: {response.get('error')}"
                )
            elif tool_id == "zap_spider":
                response = self.client.post_json(
                    f"{base}:spider",
                    {
                        "actor_id": self.config.actor_id,
                        "url": str(arguments.get("url") or ""),
                        "max_depth": max(0, min(10, safe_int(arguments.get("max_depth"), default=2))),
                        "reason": str(arguments.get("reason") or "Agent ZAP spider"),
                    },
                )
                summary = f"ZAP spider started scan_id={response.get('scanId') or response.get('scan_id') or '?'}"
            elif tool_id == "zap_active_scan":
                response = self.client.post_json(
                    f"{base}:active-scan",
                    {
                        "actor_id": self.config.actor_id,
                        "url": str(arguments.get("url") or ""),
                        "max_depth": max(0, min(10, safe_int(arguments.get("max_depth"), default=2))),
                        "reason": str(arguments.get("reason") or "Agent ZAP active scan"),
                    },
                )
                summary = f"ZAP active scan started scan_id={response.get('scanId') or response.get('scan_id') or '?'}"
            elif tool_id == "zap_scan_status":
                scan_id = str(arguments.get("scan_id") or "").strip()
                kind = str(arguments.get("kind") or "spider")
                response = self.client.get_json(
                    f"{base}:scan-status?scan_id={quote(scan_id, safe='')}&kind={quote(kind, safe='')}"
                )
                summary = (
                    f"ZAP {kind} scan {scan_id} at {response.get('percent')}% "
                    f"(poll in {response.get('poll_interval_seconds')}s)"
                )
            elif tool_id == "zap_findings":
                response = self.client.post_json(
                    f"{base}:findings",
                    {
                        "actor_id": self.config.actor_id,
                        "base_url": str(arguments.get("base_url") or ""),
                        "reason": str(arguments.get("reason") or "Agent ZAP findings"),
                    },
                )
                alerts = response.get("alerts") or ()
                summary = f"ZAP returned {response.get('alert_count') or len(alerts)} alert(s) (candidate findings)."
            else:
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="invalid_arguments",
                    summary=f"Unknown ZAP tool: {tool_id}",
                    stdout={"tool_id": tool_id, "error": "unknown_zap_tool"},
                    stderr="unknown_zap_tool",
                    command=("control-plane", "zap", "unknown"),
                    request_arguments=arguments,
                )
        except Exception as exc:  # noqa: BLE001 - ZAP failures become repairable observations
            return self._synthetic_result(
                tool_id=tool_id,
                status="failed",
                summary=f"{tool_id} failed: {type(exc).__name__}: {exc}",
                stdout={"error_type": type(exc).__name__, "error": str(exc)},
                stderr=str(exc),
                command=("control-plane", "zap", tool_id),
                request_arguments=arguments,
            )
        return self._synthetic_result(
            tool_id=tool_id,
            status="success",
            summary=summary,
            stdout=response,
            stderr="",
            command=("control-plane", "zap", tool_id),
            request_arguments=arguments,
        )

class _ApiContractToolMixin:
    def _call_api_contract_tool(self, tool_id: str, arguments: dict[str, Any]) -> Any:
        base = f"/engagements/{quote(self.config.engagement_id, safe='')}/api-contracts"
        try:
            if tool_id == "api_contract_import":
                spec = arguments.get("spec")
                if not isinstance(spec, dict) or not spec:
                    return self._synthetic_result(
                        tool_id=tool_id,
                        status="invalid_arguments",
                        summary="api_contract_import requires a spec object (OpenAPI/Postman JSON).",
                        stdout={"error": "spec_required"},
                        stderr="spec_required",
                        command=("control-plane", "api-contracts", "import"),
                        request_arguments=arguments,
                    )
                response = self.client.post_json(
                    f"{base}:import",
                    {
                        "actor_id": self.config.actor_id,
                        "source": str(arguments.get("source") or "openapi"),
                        "name": str(arguments.get("name") or ""),
                        "base_url": str(arguments.get("base_url") or ""),
                        "spec": spec,
                    },
                )
                endpoints = response.get("endpoints") or ()
                summary = (
                    f"API contract imported: {response.get('contract_id')} "
                    f"({len(endpoints)} endpoints, source={response.get('source')})."
                )
            elif tool_id == "api_contract_list":
                response = self.client.get_json(base)
                contracts = (
                    response.get("contracts")
                    if isinstance(response.get("contracts"), list)
                    else []
                )
                summary = f"{len(contracts)} API contract(s) available."
            else:
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="invalid_arguments",
                    summary=f"Unknown API contract tool: {tool_id}",
                    stdout={"tool_id": tool_id, "error": "unknown_api_contract_tool"},
                    stderr="unknown_api_contract_tool",
                    command=("control-plane", "api-contracts", "unknown"),
                    request_arguments=arguments,
                )
        except Exception as exc:  # noqa: BLE001 - contract failures become repairable observations
            return self._synthetic_result(
                tool_id=tool_id,
                status="failed",
                summary=f"{tool_id} failed: {type(exc).__name__}: {exc}",
                stdout={"error_type": type(exc).__name__, "error": str(exc)},
                stderr=str(exc),
                command=("control-plane", "api-contracts", tool_id),
                request_arguments=arguments,
            )
        return self._synthetic_result(
            tool_id=tool_id,
            status="success",
            summary=summary,
            stdout=response,
            stderr="",
            command=("control-plane", "api-contracts", tool_id),
            request_arguments=arguments,
        )

class _SelfBuiltToolMixin:
    def _call_self_built_tool(self, tool_id: str, arguments: dict[str, Any]) -> Any:
        engagement = quote(self.config.engagement_id, safe="")
        actor = quote(self.config.actor_id, safe="")
        try:
            if tool_id == "payload_generate":
                response = self.client.post_json(
                    f"/engagements/{engagement}/payloads:generate",
                    {
                        "actor_id": self.config.actor_id,
                        "payload_class": str(arguments.get("payload_class") or ""),
                        "limit": max(1, min(100, safe_int(arguments.get("limit"), default=20))),
                        "encoding": str(arguments.get("encoding") or "none"),
                        "reason": str(arguments.get("reason") or "Agent payload generation"),
                    },
                )
                payloads = response.get("payloads") or ()
                summary = f"{len(payloads)} payload(s) generated for {response.get('payload_class')} ({response.get('encoding')})."
            elif tool_id == "secret_scan_run":
                response = self.client.post_json(
                    f"/engagements/{engagement}/secret-scan:run",
                    {
                        "actor_id": self.config.actor_id,
                        "artifact_uri": str(arguments.get("artifact_uri") or ""),
                        "path": str(arguments.get("path") or ""),
                        "reason": str(arguments.get("reason") or "Agent secret scan"),
                    },
                )
                matches = response.get("matches") or ()
                summary = f"Secret scan found {len(matches)} credential-like match(es) (redacted)."
            elif tool_id == "proxy_session_start":
                response = self.client.post_json(
                    f"/engagements/{engagement}/proxy:start",
                    {
                        "actor_id": self.config.actor_id,
                        "kind": str(arguments.get("kind") or "mitm"),
                        "listen_port": max(1024, min(65535, safe_int(arguments.get("listen_port"), default=8081))),
                        "target": str(arguments.get("target") or ""),
                        "reason": str(arguments.get("reason") or "Agent proxy session"),
                    },
                )
                summary = (
                    f"Proxy session {response.get('session_id')} started "
                    f"({response.get('kind')} on 127.0.0.1:{response.get('listen_port')})."
                )
            elif tool_id == "proxy_session_status":
                session_id = str(arguments.get("session_id") or "").strip()
                response = self.client.get_json(
                    f"/engagements/{engagement}/proxy:status?session_id={quote(session_id, safe='')}"
                )
                summary = f"Proxy session {session_id} status={response.get('status')}."
            elif tool_id == "proxy_session_stop":
                response = self.client.post_json(
                    f"/engagements/{engagement}/proxy:stop",
                    {
                        "actor_id": self.config.actor_id,
                        "session_id": str(arguments.get("session_id") or ""),
                        "reason": str(arguments.get("reason") or "Agent proxy stop"),
                    },
                )
                summary = f"Proxy session {response.get('session_id')} stopped."
            elif tool_id == "tcp_send_raw":
                response = self.client.post_json(
                    f"/engagements/{engagement}/proxy:send-raw",
                    {
                        "actor_id": self.config.actor_id,
                        "target": str(arguments.get("target") or ""),
                        "data": str(arguments.get("data") or ""),
                    },
                )
                summary = (
                    f"Raw TCP send to {arguments.get('target')} status={response.get('status')}. "
                    f"Response: {response.get('output') or response.get('error') or ''}"
                )
            elif tool_id == "api_contract_plan":
                contract_id = str(arguments.get("contract_id") or "").strip()
                response = self.client.post_json(
                    f"/engagements/{engagement}/api-contracts/{quote(contract_id, safe='')}:plan?actor_id={actor}",
                    {"actor_id": self.config.actor_id},
                )
                workorders = response.get("workorders") or ()
                summary = (
                    f"API contract {contract_id} planned into "
                    f"{len(workorders)} channel work order(s) (projected to ChannelTestJournal)."
                )
            else:
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="invalid_arguments",
                    summary=f"Unknown self-built tool: {tool_id}",
                    stdout={"tool_id": tool_id, "error": "unknown_self_built_tool"},
                    stderr="unknown_self_built_tool",
                    command=("control-plane", "self-built", "unknown"),
                    request_arguments=arguments,
                )
        except Exception as exc:  # noqa: BLE001 - failures become repairable observations
            return self._synthetic_result(
                tool_id=tool_id,
                status="failed",
                summary=f"{tool_id} failed: {type(exc).__name__}: {exc}",
                stdout={"error_type": type(exc).__name__, "error": str(exc)},
                stderr=str(exc),
                command=("control-plane", "self-built", tool_id),
                request_arguments=arguments,
            )
        return self._synthetic_result(
            tool_id=tool_id,
            status="success",
            summary=summary,
            stdout=response,
            stderr="",
            command=("control-plane", "self-built", tool_id),
            request_arguments=arguments,
        )

class _ExternalMcpToolMixin:
    def _call_external_mcp_tool(
        self,
        tool_id: str,
        arguments: dict[str, Any],
        *,
        confirmed: bool = False,
    ) -> Any:
        parts = tool_id.split(":", 2)
        if len(parts) != 3 or not parts[1] or not parts[2]:
            return self._synthetic_result(
                tool_id=tool_id,
                status="invalid_arguments",
                summary=_localized(
                    self.envelope,
                    "外部 MCP 工具 ID 必须使用 external_mcp:<server_id>:<tool_name> 格式。",
                    "External MCP tool id must use external_mcp:<server_id>:<tool_name>.",
                ),
                stdout={"tool_id": tool_id, "error": "invalid_external_mcp_tool_id"},
                stderr="invalid_external_mcp_tool_id",
                command=("control-plane", "external-mcp", "invalid"),
                request_arguments=arguments,
            )
        server_id, tool_name = parts[1], parts[2]
        agent_role = str(self.task.get("agent_role") or "supervisor")
        if agent_role not in {"supervisor", "web_asset_intelligence", "host_pentest", "subagent"}:
            agent_role = "supervisor"

        def post_external_mcp_tool(
            _gateway_tool_id: str,
            gateway_arguments: dict[str, Any],
        ) -> dict[str, Any]:
            try:
                return self.client.post_json(
                    (
                        f"/engagements/{quote(self.config.engagement_id, safe='')}/mcp-connectors/"
                        f"{quote(server_id, safe='')}/tools/{quote(tool_name, safe='')}:call"
                    ),
                    {
                        "agent_role": agent_role,
                        "current_phase": str(self.envelope.get("node_phase") or self.task.get("phase") or ""),
                        "target_asset_ids": list(self.task.get("target_asset_ids") or []),
                        "host_run_id": self.task.get("host_run_id") or None,
                        "arguments": {
                            key: value for key, value in gateway_arguments.items() if key != "reason"
                        },
                        "dry_run": not self.config.execute_tools,
                        "confirmed": confirmed,
                        "risk_mode": self.mode,
                        "actor_id": self.config.actor_id,
                        "reason": str(
                            gateway_arguments.get("reason")
                            or "Agent selected an approved external MCP tool"
                        ),
                    },
                )
            except Exception as exc:  # noqa: BLE001 - external connector failures are Agent observations.
                offline = any(
                    marker in type(exc).__name__
                    for marker in ("Connection", "Timeout", "URLError", "OSError")
                )
                failure_label = "external_mcp_server_offline" if offline else "external_mcp_error"
                return {
                    "status": "failed",
                    "result": {
                        "tool_id": tool_id,
                        "error_type": type(exc).__name__,
                        "error": str(exc),
                        "failure_category": failure_label,
                    },
                    "error": f"{failure_label}: {str(exc)[:800]}",
                }

        gateway = ExternalMCPToolGateway(
            post_external_mcp_tool,
            engagement_id=self.config.engagement_id,
            run_id=self.store.run_id,
            agent_role=agent_role,
            worker_kind=str(self.task.get("worker_kind") or "agent_worker"),
            policy_tracker=self._external_mcp_policy_tracker,
        )
        gateway_result = gateway.execute(tool_id, arguments)
        self._external_mcp_gateway_calls.extend(gateway.calls)
        trace = gateway.calls[-1] if gateway.calls else {}
        response_preview = str(gateway_result.payload.get("response_preview") or "")
        try:
            return self._synthetic_result(
                tool_id=tool_id,
                status=gateway_result.status,
                summary=response_preview
                or gateway_result.error
                or f"External MCP call {gateway_result.status}.",
                stdout={
                    "tool_id": gateway_result.tool_id,
                    "status": gateway_result.status,
                    "decision": str(gateway_result.payload.get("decision") or ""),
                    "artifact_refs": dict(gateway_result.artifact_refs),
                    "result": dict(gateway_result.payload),
                    "error": gateway_result.error,
                    "gateway_trace": trace,
                },
                stderr=gateway_result.error if gateway_result.status not in {"success", "dry_run"} else "",
                command=("control-plane", "external-mcp", server_id, tool_name),
                request_arguments=arguments,
                gateway_trace=trace,
            )
        except Exception as exc:  # noqa: BLE001 - synthetic-result failures remain Agent observations.
            return self._synthetic_result(
                tool_id=tool_id,
                status="failed",
                summary=f"External MCP result persistence failed: {type(exc).__name__}: {exc}",
                stdout={
                    "tool_id": tool_id,
                    "error_type": type(exc).__name__,
                    "error": str(exc),
                    "failure_category": "external_mcp_result_persistence_error",
                    "gateway_result": {
                        "status": gateway_result.status,
                        "error": gateway_result.error,
                    },
                },
                stderr=f"external_mcp_result_persistence_error: {str(exc)[:800]}",
                command=("control-plane", "external-mcp", server_id, tool_name),
                request_arguments=arguments,
            )

