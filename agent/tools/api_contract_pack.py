from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import yaml

from netsec_runtime_v3_contracts import (
    CapabilityPackDefinition,
    CapabilityProviderKind,
)

from agent.kernel.arguments import CapabilityArgumentError
from agent.tools.capability_pack_support import (
    bounded_int,
    bounded_text,
    descriptor,
    load_text_input,
    safe_url,
    workspace_path,
)
from agent.tools.capability_packs import CapabilityPack
from agent.kernel.execution_limits import raise_if_deadline_expired
from agent.tools.proto_contract_pack import inspect_proto


API_TEXT_LIMIT = 4 * 1024 * 1024
API_NODE_LIMIT = 5000
API_CHANGE_LIMIT = 4000
OPENAPI_PARAMETER_LIMIT = 64
OPENAPI_SECURITY_LIMIT = 32
OPENAPI_SERVER_LIMIT = 32
OPENAPI_SCHEMA_PROPERTY_LIMIT = 128
OPENAPI_SCHEMA_REQUIRED_LIMIT = 128
OPENAPI_SCHEMA_ENUM_LIMIT = 32
OPENAPI_SCHEMA_COMBINATOR_LIMIT = 32
ASYNC_MAPPING_KEY_LIMIT = 128
_OPENAPI_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")


def _structured_document(text: str, label: str) -> Mapping[str, Any]:
    try:
        payload = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise CapabilityArgumentError(f"{label} must be valid JSON or YAML") from exc
    if not isinstance(payload, Mapping):
        raise CapabilityArgumentError(f"{label} root must be an object")
    return payload


def _read_structured_path(workspace: Path, raw_path: Any, label: str) -> tuple[Mapping[str, Any], str]:
    path = workspace_path(workspace, raw_path, required=True)
    assert path is not None
    if not path.is_file():
        raise CapabilityArgumentError(f"{label} must be a workspace file")
    try:
        with path.open("rb") as handle:
            data = handle.read(API_TEXT_LIMIT + 1)
    except OSError as exc:
        raise CapabilityArgumentError(f"{label} could not be read") from exc
    if len(data) > API_TEXT_LIMIT:
        raise CapabilityArgumentError(f"{label} exceeds {API_TEXT_LIMIT} bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CapabilityArgumentError(f"{label} must be UTF-8 text") from exc
    return _structured_document(text, label), f"workspace:{path.relative_to(workspace.resolve()).as_posix()}"


def _resolve_ref(document: Mapping[str, Any], value: Any, depth: int = 0) -> Any:
    current = value
    while depth < 8 and isinstance(current, Mapping):
        reference = current.get("$ref")
        if not isinstance(reference, str) or not reference.startswith("#/"):
            return current
        target: Any = document
        for part in reference[2:].split("/"):
            key = part.replace("~1", "/").replace("~0", "~")
            if isinstance(target, Mapping) and key in target:
                target = target[key]
            else:
                return current
        current = target
        depth += 1
    return current


def _schema_summary(
    document: Mapping[str, Any],
    schema: Any,
    *,
    depth: int = 0,
) -> dict[str, Any]:
    resolved = _resolve_ref(document, schema)
    if not isinstance(resolved, Mapping):
        return {"type": type(resolved).__name__ if resolved is not None else "null"}
    if depth >= 8:
        return {
            "depth_limited": True,
            "truncated": True,
            "type": bounded_text(resolved.get("type"), 64),
        }
    summary: dict[str, Any] = {}
    for field in ("type", "format", "nullable", "readOnly", "writeOnly", "deprecated"):
        if field in resolved:
            summary[field] = resolved[field] if isinstance(resolved[field], (bool, str, int, float)) else bounded_text(resolved[field], 128)
    required = resolved.get("required")
    if isinstance(required, Sequence) and not isinstance(required, (str, bytes)):
        required_items = list(required)
        summary["required"] = sorted(
            bounded_text(item, 256)
            for item in required_items[:OPENAPI_SCHEMA_REQUIRED_LIMIT]
        )
        if len(required_items) > OPENAPI_SCHEMA_REQUIRED_LIMIT:
            summary["required_truncated"] = True
            summary["truncated"] = True
    enum = resolved.get("enum")
    if isinstance(enum, Sequence) and not isinstance(enum, (str, bytes)):
        enum_items = list(enum)
        summary["enum_count"] = len(enum_items)
        summary["enum_values"] = [
            str(item)[:128] for item in enum_items[:OPENAPI_SCHEMA_ENUM_LIMIT]
        ]
        if len(enum_items) > OPENAPI_SCHEMA_ENUM_LIMIT:
            summary["enum_truncated"] = True
            summary["truncated"] = True
    if "default" in resolved:
        summary["default_present"] = True
    if "additionalProperties" in resolved:
        additional = resolved.get("additionalProperties")
        summary["additional_properties"] = _schema_summary(document, additional, depth=depth + 1) if isinstance(additional, Mapping) else bool(additional)
    properties = resolved.get("properties")
    if isinstance(properties, Mapping):
        property_items = {str(key): value for key, value in properties.items()}
        keys = sorted(property_items)
        summary["properties"] = {
            key: _schema_summary(document, property_items[key], depth=depth + 1)
            for key in keys[:OPENAPI_SCHEMA_PROPERTY_LIMIT]
        }
        if len(keys) > OPENAPI_SCHEMA_PROPERTY_LIMIT:
            summary["properties_truncated"] = True
            summary["truncated"] = True
    for combinator in ("items",):
        if combinator in resolved:
            summary[combinator] = _schema_summary(document, resolved.get(combinator), depth=depth + 1)
    for combinator in ("oneOf", "anyOf", "allOf"):
        options = resolved.get(combinator)
        if isinstance(options, Sequence) and not isinstance(options, (str, bytes)):
            option_items = list(options)
            summary[combinator] = [
                _schema_summary(document, item, depth=depth + 1)
                for item in option_items[:OPENAPI_SCHEMA_COMBINATOR_LIMIT]
            ]
            if len(option_items) > OPENAPI_SCHEMA_COMBINATOR_LIMIT:
                summary[f"{combinator}_truncated"] = True
                summary["truncated"] = True
    return summary


def _has_projection_truncation(value: Any) -> bool:
    if isinstance(value, Mapping):
        if value.get("truncated") is True:
            return True
        if any(
            key.endswith("_truncated") and flag is True
            for key, flag in value.items()
        ):
            return True
        return any(_has_projection_truncation(item) for item in value.values())
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return any(_has_projection_truncation(item) for item in value)
    return False


def _security_value(raw: Any) -> tuple[list[dict[str, list[str]]], bool]:
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
        return [], False
    requirements = list(raw)
    truncated = len(requirements) > OPENAPI_SECURITY_LIMIT
    output: list[dict[str, list[str]]] = []
    for requirement in requirements[:OPENAPI_SECURITY_LIMIT]:
        if not isinstance(requirement, Mapping):
            continue
        row: dict[str, list[str]] = {}
        items = sorted(requirement.items(), key=lambda item: str(item[0]))
        if len(items) > 32:
            truncated = True
        for name, scopes in items[:32]:
            if isinstance(scopes, Sequence) and not isinstance(scopes, (str, bytes)):
                scope_items = list(scopes)
                if len(scope_items) > 64:
                    truncated = True
                row[bounded_text(name, 256)] = sorted(
                    bounded_text(scope, 256)
                    for scope in scope_items[:64]
                )
            else:
                row[bounded_text(name, 256)] = []
        output.append(row)
    return output, truncated


def _openapi_parameters(
    document: Mapping[str, Any],
    path_item: Mapping[str, Any],
    operation: Mapping[str, Any],
) -> tuple[dict[str, dict[str, Any]], bool]:
    parameters: dict[str, dict[str, Any]] = {}
    truncated = False
    seen_items = 0
    for source in (path_item.get("parameters"), operation.get("parameters")):
        if not isinstance(source, Sequence) or isinstance(source, (str, bytes)):
            continue
        for raw in source:
            seen_items += 1
            if seen_items % 256 == 0:
                raise_if_deadline_expired()
            parameter = _resolve_ref(document, raw)
            if not isinstance(parameter, Mapping):
                continue
            location = bounded_text(parameter.get("in"), 64)
            name = bounded_text(parameter.get("name"), 256)
            if not location or not name:
                continue
            key = f"{location}:{name}"
            if key not in parameters and len(parameters) >= OPENAPI_PARAMETER_LIMIT:
                truncated = True
                continue
            parameters[key] = {
                "name": name,
                "in": location,
                "required": bool(parameter.get("required")),
                "schema": _schema_summary(document, parameter.get("schema")),
            }
    return parameters, truncated


def _request_body(
    document: Mapping[str, Any],
    operation: Mapping[str, Any],
) -> tuple[dict[str, Any] | None, bool]:
    raw_body = _resolve_ref(document, operation.get("requestBody"))
    if not isinstance(raw_body, Mapping):
        return None, False
    content = raw_body.get("content")
    content_rows: dict[str, Any] = {}
    truncated = False
    if isinstance(content, Mapping):
        content_items = {str(key): value for key, value in content.items()}
        names = sorted(content_items)
        if len(names) > 32:
            truncated = True
        for name in names[:32]:
            media = content_items.get(name)
            if isinstance(media, Mapping):
                content_rows[name[:128]] = _schema_summary(document, media.get("schema"))
    return {"required": bool(raw_body.get("required")), "content": content_rows}, truncated


def _responses(
    document: Mapping[str, Any],
    operation: Mapping[str, Any],
) -> tuple[dict[str, Any], bool]:
    raw = operation.get("responses")
    output: dict[str, Any] = {}
    if not isinstance(raw, Mapping):
        return output, False
    response_items = {str(key): value for key, value in raw.items()}
    statuses = sorted(response_items)
    truncated = len(statuses) > 64
    for status in statuses[:64]:
        response = _resolve_ref(document, response_items.get(status))
        if not isinstance(response, Mapping):
            output[status] = {}
            continue
        content = response.get("content")
        content_rows: dict[str, Any] = {}
        if isinstance(content, Mapping):
            content_items = {str(key): value for key, value in content.items()}
            names = sorted(content_items)
            if len(names) > 32:
                truncated = True
            for name in names[:32]:
                media = content_items.get(name)
                if isinstance(media, Mapping):
                    content_rows[name[:128]] = _schema_summary(document, media.get("schema"))
        output[status] = content_rows
    return output, truncated


def _servers(value: Any) -> tuple[list[str], bool]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        return [], False
    rows = list(value)
    urls: list[str] = []
    for item in rows[:OPENAPI_SERVER_LIMIT]:
        if isinstance(item, Mapping):
            url = safe_url(item.get("url"), 1024)
            if url:
                urls.append(url)
    return urls, len(rows) > OPENAPI_SERVER_LIMIT


def _normalize_openapi(document: Mapping[str, Any], limit: int) -> tuple[dict[str, Any], bool]:
    version = document.get("openapi") or document.get("swagger")
    if not isinstance(version, str):
        raise CapabilityArgumentError("OpenAPI document requires openapi or swagger version")
    paths = document.get("paths")
    if not isinstance(paths, Mapping):
        raise CapabilityArgumentError("OpenAPI document requires a paths object")
    global_security, global_security_truncated = _security_value(
        document.get("security")
    )
    global_servers, global_servers_truncated = _servers(document.get("servers"))
    truncated = global_security_truncated or global_servers_truncated
    if not global_servers and document.get("host"):
        host = bounded_text(document.get("host"), 512)
        base_path = bounded_text(document.get("basePath"), 512)
        schemes = document.get("schemes")
        if isinstance(schemes, Sequence) and not isinstance(schemes, (str, bytes)):
            scheme_items = list(schemes)
            if len(scheme_items) > 8:
                truncated = True
            selected_schemes = [
                bounded_text(item, 32) for item in scheme_items[:8]
            ]
        else:
            selected_schemes = ["https"]
        global_servers = [
            safe_url(f"{scheme}://{host}{base_path}", 1024)
            for scheme in selected_schemes
            if scheme
        ]
    operations: dict[str, dict[str, Any]] = {}
    for path_index, (raw_path, raw_item) in enumerate(paths.items()):
        if path_index % 128 == 0:
            raise_if_deadline_expired()
        path = bounded_text(raw_path, 1024)
        path_item = _resolve_ref(document, raw_item)
        if not isinstance(path_item, Mapping):
            continue
        path_security, path_security_truncated = _security_value(
            path_item.get("security")
        )
        path_servers, path_servers_truncated = _servers(path_item.get("servers"))
        truncated = truncated or path_security_truncated or path_servers_truncated
        for method in _OPENAPI_METHODS:
            operation = path_item.get(method)
            if not isinstance(operation, Mapping):
                continue
            key = f"{method.upper()} {path}"
            if len(operations) >= limit:
                truncated = True
                continue
            if "security" in operation:
                operation_security, operation_security_truncated = _security_value(
                    operation.get("security")
                )
            else:
                operation_security = path_security or global_security
                operation_security_truncated = False
            operation_servers, operation_servers_truncated = _servers(
                operation.get("servers")
            )
            parameters, parameters_truncated = _openapi_parameters(
                document,
                path_item,
                operation,
            )
            request_body, request_body_truncated = _request_body(document, operation)
            responses, responses_truncated = _responses(document, operation)
            raw_tags = operation.get("tags")
            if isinstance(raw_tags, Sequence) and not isinstance(raw_tags, (str, bytes)):
                tag_items = list(raw_tags)
                tags = sorted(
                    bounded_text(tag, 128) for tag in tag_items[:64]
                )
                tags_truncated = len(tag_items) > 64
            else:
                tags = []
                tags_truncated = False
            operation_record = {
                "method": method.upper(),
                "path": path,
                "operation_id": bounded_text(operation.get("operationId"), 256),
                "deprecated": bool(operation.get("deprecated")),
                "security": operation_security,
                "servers": operation_servers or path_servers or global_servers,
                "parameters": parameters,
                "request_body": request_body,
                "responses": responses,
                "tags": tags,
            }
            operations[key] = operation_record
            truncated = bool(
                truncated
                or operation_security_truncated
                or operation_servers_truncated
                or parameters_truncated
                or request_body_truncated
                or responses_truncated
                or tags_truncated
                or _has_projection_truncation(operation_record)
            )
    return {"version": bounded_text(version, 64), "security": global_security, "servers": global_servers, "operations": operations}, truncated


def _record_change(changes: list[dict[str, Any]], limit: int, **row: Any) -> bool:
    if len(changes) >= limit:
        return True
    changes.append({key: value for key, value in row.items() if value is not None})
    return False


def _schema_diff(before: Mapping[str, Any], after: Mapping[str, Any], path: str) -> list[tuple[str, Any, Any]]:
    diffs: list[tuple[str, Any, Any]] = []
    for field in ("type", "format", "nullable"):
        if before.get(field) != after.get(field):
            diffs.append((f"{path}.{field}", before.get(field), after.get(field)))
    before_required = set(before.get("required") or ())
    after_required = set(after.get("required") or ())
    if after_required - before_required:
        diffs.append((f"{path}.required_added", sorted(after_required - before_required), None))
    if before_required - after_required:
        diffs.append((f"{path}.required_removed", sorted(before_required - after_required), None))
    before_props = before.get("properties") if isinstance(before.get("properties"), Mapping) else {}
    after_props = after.get("properties") if isinstance(after.get("properties"), Mapping) else {}
    for name in sorted(set(before_props) - set(after_props)):
        diffs.append((f"{path}.property_removed", name, None))
    for name in sorted(set(after_props) - set(before_props)):
        diffs.append((f"{path}.property_added", None, name))
    for name in sorted(set(before_props) & set(after_props)):
        left, right = before_props[name], after_props[name]
        if isinstance(left, Mapping) and isinstance(right, Mapping):
            diffs.extend(_schema_diff(left, right, f"{path}.{name}"))
    before_items = before.get("items")
    after_items = after.get("items")
    if isinstance(before_items, Mapping) and isinstance(after_items, Mapping):
        diffs.extend(_schema_diff(before_items, after_items, f"{path}.items"))
    if before.get("enum_values") != after.get("enum_values"):
        diffs.append((f"{path}.enum_changed", before.get("enum_values"), after.get("enum_values")))
    return diffs


def inspect_openapi_diff(arguments: Mapping[str, Any], workspace: Path) -> Mapping[str, Any]:
    baseline_doc, baseline_source = _read_structured_path(workspace, arguments.get("baseline_path"), "baseline OpenAPI")
    candidate_doc, candidate_source = _read_structured_path(workspace, arguments.get("candidate_path"), "candidate OpenAPI")
    limit = bounded_int(arguments, "limit", default=1000, minimum=1, maximum=API_NODE_LIMIT)
    baseline, baseline_truncated = _normalize_openapi(baseline_doc, limit)
    candidate, candidate_truncated = _normalize_openapi(candidate_doc, limit)
    before_ops = baseline["operations"]
    after_ops = candidate["operations"]
    added = sorted(set(after_ops) - set(before_ops))
    removed = sorted(set(before_ops) - set(after_ops))
    facts: set[str] = set()
    changes: list[dict[str, Any]] = []
    change_truncated = False
    if baseline["security"] != candidate["security"]:
        facts.add("global_security_changed")
        change_truncated = _record_change(changes, API_CHANGE_LIMIT, operation="*", area="security", kind="global_security_changed", before=baseline["security"], after=candidate["security"]) or change_truncated
    if baseline["servers"] != candidate["servers"]:
        facts.add("global_servers_changed")
        change_truncated = _record_change(changes, API_CHANGE_LIMIT, operation="*", area="servers", kind="global_servers_changed", before=baseline["servers"], after=candidate["servers"]) or change_truncated
    changed_operations: list[dict[str, Any]] = []
    for operation_id in sorted(set(before_ops) & set(after_ops)):
        if len(changes) >= API_CHANGE_LIMIT:
            change_truncated = True
            break
        if len(changed_operations) >= limit:
            change_truncated = True
            break
        before = before_ops[operation_id]
        after = after_ops[operation_id]
        operation_facts: set[str] = set()
        op_changes: list[dict[str, Any]] = []
        if not before["deprecated"] and after["deprecated"]:
            operation_facts.add("operation_deprecated")
            change_truncated = _record_change(op_changes, API_CHANGE_LIMIT, operation=operation_id, area="metadata", kind="deprecated", before=False, after=True) or change_truncated
        if before["security"] != after["security"]:
            if before["security"] and not after["security"]:
                operation_facts.add("operation_security_removed")
            else:
                operation_facts.add("operation_security_changed")
            change_truncated = _record_change(op_changes, API_CHANGE_LIMIT, operation=operation_id, area="security", kind="security_changed", before=before["security"], after=after["security"]) or change_truncated
        before_params, after_params = before["parameters"], after["parameters"]
        for key in sorted(set(after_params) - set(before_params)):
            parameter = after_params[key]
            operation_facts.add("required_parameter_added" if parameter["required"] else "optional_parameter_added")
            change_truncated = _record_change(op_changes, API_CHANGE_LIMIT, operation=operation_id, area="parameters", kind="parameter_added", path=key, after=parameter) or change_truncated
        for key in sorted(set(before_params) - set(after_params)):
            operation_facts.add("parameter_removed")
            change_truncated = _record_change(op_changes, API_CHANGE_LIMIT, operation=operation_id, area="parameters", kind="parameter_removed", path=key, before=before_params[key]) or change_truncated
        for key in sorted(set(before_params) & set(after_params)):
            if before_params[key]["required"] != after_params[key]["required"]:
                if after_params[key]["required"]:
                    operation_facts.add("parameter_became_required")
                else:
                    operation_facts.add("parameter_became_optional")
                change_truncated = _record_change(op_changes, API_CHANGE_LIMIT, operation=operation_id, area="parameters", kind="required_changed", path=key, before=before_params[key]["required"], after=after_params[key]["required"]) or change_truncated
            for path, old, new in _schema_diff(before_params[key]["schema"], after_params[key]["schema"], key):
                operation_facts.add("parameter_schema_changed")
                change_truncated = _record_change(op_changes, API_CHANGE_LIMIT, operation=operation_id, area="parameters", kind="schema_changed", path=path, before=old, after=new) or change_truncated
        before_body, after_body = before["request_body"], after["request_body"]
        if before_body is None and after_body is not None:
            operation_facts.add("request_body_required_added" if after_body["required"] else "request_body_added")
            change_truncated = _record_change(op_changes, API_CHANGE_LIMIT, operation=operation_id, area="request", kind="request_body_added", after=after_body) or change_truncated
        elif before_body is not None and after_body is None:
            operation_facts.add("request_body_removed")
            change_truncated = _record_change(op_changes, API_CHANGE_LIMIT, operation=operation_id, area="request", kind="request_body_removed", before=before_body) or change_truncated
        elif before_body is not None and after_body is not None:
            if before_body["required"] != after_body["required"]:
                operation_facts.add("request_body_became_required" if after_body["required"] else "request_body_became_optional")
                change_truncated = _record_change(op_changes, API_CHANGE_LIMIT, operation=operation_id, area="request", kind="required_changed", before=before_body["required"], after=after_body["required"]) or change_truncated
            for content in sorted(set(after_body["content"]) - set(before_body["content"])):
                operation_facts.add("request_content_added")
                change_truncated = _record_change(op_changes, API_CHANGE_LIMIT, operation=operation_id, area="request", kind="content_added", path=content) or change_truncated
            for content in sorted(set(before_body["content"]) - set(after_body["content"])):
                operation_facts.add("request_content_removed")
                change_truncated = _record_change(op_changes, API_CHANGE_LIMIT, operation=operation_id, area="request", kind="content_removed", path=content) or change_truncated
            for content in sorted(set(before_body["content"]) & set(after_body["content"])):
                for path, old, new in _schema_diff(before_body["content"][content], after_body["content"][content], f"request.{content}"):
                    operation_facts.add("request_schema_changed")
                    change_truncated = _record_change(op_changes, API_CHANGE_LIMIT, operation=operation_id, area="request", kind="schema_changed", path=path, before=old, after=new) or change_truncated
        before_responses, after_responses = before["responses"], after["responses"]
        for status in sorted(set(before_responses) - set(after_responses)):
            operation_facts.add("success_response_removed" if status.startswith("2") else "response_removed")
            change_truncated = _record_change(op_changes, API_CHANGE_LIMIT, operation=operation_id, area="responses", kind="response_removed", path=status) or change_truncated
        for status in sorted(set(after_responses) - set(before_responses)):
            operation_facts.add("response_added")
            change_truncated = _record_change(op_changes, API_CHANGE_LIMIT, operation=operation_id, area="responses", kind="response_added", path=status) or change_truncated
        for status in sorted(set(before_responses) & set(after_responses)):
            for content in sorted(set(before_responses[status]) ^ set(after_responses[status])):
                operation_facts.add("response_content_changed")
                change_truncated = _record_change(op_changes, API_CHANGE_LIMIT, operation=operation_id, area="responses", kind="content_changed", path=f"{status}:{content}") or change_truncated
            for content in sorted(set(before_responses[status]) & set(after_responses[status])):
                for path, old, new in _schema_diff(before_responses[status][content], after_responses[status][content], f"response.{status}.{content}"):
                    operation_facts.add("response_schema_changed")
                    change_truncated = _record_change(op_changes, API_CHANGE_LIMIT, operation=operation_id, area="responses", kind="schema_changed", path=path, before=old, after=new) or change_truncated
        if op_changes:
            facts.update(operation_facts)
            changed_operations.append({"operation": operation_id, "facts": sorted(operation_facts), "changes": op_changes[:256]})
            changes.extend(op_changes)
    return {
        "kind": "api_openapi_diff",
        "status": "ok",
        "summary": (
            f"OpenAPI diff: +{len(added)} / -{len(removed)} operations, "
            f"{len(changed_operations)} changed operation(s)"
        ),
        "payload": {
            "baseline": baseline_source,
            "candidate": candidate_source,
            "baseline_version": baseline["version"],
            "candidate_version": candidate["version"],
            "operation_count_before": len(before_ops),
            "operation_count_after": len(after_ops),
            "added_operations": added[:limit],
            "removed_operations": removed[:limit],
            "changed_operations": changed_operations,
            "change_facts": sorted(facts),
            "changes": changes[:API_CHANGE_LIMIT],
            "limits": {"operations": limit, "changes": API_CHANGE_LIMIT},
            "truncated": bool(baseline_truncated or candidate_truncated or change_truncated or len(added) > limit or len(removed) > limit),
        },
    }


def _mapping_keys(
    value: Any,
    limit: int = ASYNC_MAPPING_KEY_LIMIT,
) -> tuple[list[str], bool]:
    if not isinstance(value, Mapping):
        return [], False
    keys = sorted(bounded_text(key, 256) for key in value)
    return keys[:limit], len(keys) > limit


def _security_names(value: Any) -> tuple[list[str], bool]:
    names: set[str] = set()
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        return [], False
    requirements = list(value)
    truncated = len(requirements) > 32
    for requirement in requirements[:32]:
        if isinstance(requirement, Mapping):
            if len(requirement) > ASYNC_MAPPING_KEY_LIMIT:
                truncated = True
            names.update(bounded_text(name, 256) for name in requirement)
    projected = sorted(names)
    if len(projected) > ASYNC_MAPPING_KEY_LIMIT:
        truncated = True
        projected = projected[:ASYNC_MAPPING_KEY_LIMIT]
    return projected, truncated


def _reference_label(value: Any) -> str:
    if isinstance(value, str):
        return bounded_text(value, 512)
    if isinstance(value, Mapping):
        reference = bounded_text(value.get("$ref"), 512)
        return reference.rsplit("/", 1)[-1] if reference else ""
    return ""


def _reference_list(value: Any) -> tuple[list[str], bool]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        return [], False
    items = list(value)
    return (
        [
            label
            for label in (_reference_label(item) for item in items[:32])
            if label
        ],
        len(items) > 32,
    )


def _async_message(
    document: Mapping[str, Any],
    raw: Any,
    *,
    fallback_name: str = "",
) -> list[dict[str, Any]]:
    resolved = _resolve_ref(document, raw)
    if not isinstance(resolved, Mapping):
        return []
    one_of = resolved.get("oneOf")
    if isinstance(one_of, Sequence) and not isinstance(one_of, (str, bytes)):
        one_of_items = list(one_of)
        output: list[dict[str, Any]] = []
        for index, item in enumerate(one_of_items[:32]):
            output.extend(_async_message(document, item, fallback_name=f"{fallback_name}[{index}]"))
        if len(one_of_items) > 32:
            for row in output:
                row["truncated"] = True
        return output
    payload = resolved.get("payload")
    headers = resolved.get("headers")
    correlation = resolved.get("correlationId")
    payload_summary = _schema_summary(document, payload) if payload is not None else None
    headers_summary = _schema_summary(document, headers) if headers is not None else None
    bindings, bindings_truncated = _mapping_keys(resolved.get("bindings"))
    return [
        {
            "name": bounded_text(resolved.get("name") or fallback_name, 256),
            "title": bounded_text(resolved.get("title"), 256),
            "summary": bounded_text(resolved.get("summary"), 512),
            "content_type": bounded_text(resolved.get("contentType"), 128),
            "payload": payload_summary,
            "headers": headers_summary,
            "correlation_id": bounded_text(correlation.get("location"), 256) if isinstance(correlation, Mapping) else "",
            "bindings": bindings,
            "example_count": len(resolved.get("examples") or ()) if isinstance(resolved.get("examples"), Sequence) else 0,
            "trait_count": len(resolved.get("traits") or ()) if isinstance(resolved.get("traits"), Sequence) else 0,
            "truncated": bool(
                bindings_truncated
                or _has_projection_truncation(payload_summary)
                or _has_projection_truncation(headers_summary)
            ),
        }
    ]


def _async_message_collection(
    document: Mapping[str, Any],
    value: Any,
    *,
    limit: int,
) -> tuple[list[dict[str, Any]], bool]:
    messages: list[dict[str, Any]] = []
    truncated = False
    if isinstance(value, Mapping) and (
        any(key in value for key in ("$ref", "payload", "headers", "oneOf"))
        or isinstance(value.get("name"), str)
        or isinstance(value.get("title"), str)
    ):
        rows = _async_message(document, value)
        return rows[:limit], len(rows) > limit or any(
            bool(row.get("truncated")) for row in rows
        )
    if isinstance(value, Mapping):
        items = list(value.items())
        for name, raw in items[:limit]:
            rows = _async_message(document, raw, fallback_name=str(name))
            if any(bool(row.get("truncated")) for row in rows):
                truncated = True
            for row in rows:
                if len(messages) < limit:
                    messages.append(row)
                else:
                    truncated = True
        return messages, truncated or len(items) > limit
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        items = list(value)
        truncated = len(items) > limit
        for item in items[:limit]:
            rows = _async_message(document, item)
            if any(bool(row.get("truncated")) for row in rows):
                truncated = True
            for row in rows:
                if len(messages) < limit:
                    messages.append(row)
                else:
                    truncated = True
        return messages, truncated
    rows = _async_message(document, value)
    return rows[:limit], len(rows) > limit or any(
        bool(row.get("truncated")) for row in rows
    )


def _async_operation(
    document: Mapping[str, Any],
    name: str,
    raw: Any,
    *,
    default_action: str,
    limit: int,
) -> tuple[dict[str, Any], bool]:
    operation = _resolve_ref(document, raw)
    if not isinstance(operation, Mapping):
        return {"name": bounded_text(name, 256), "action": default_action}, False
    messages: list[dict[str, Any]] = []
    truncated = False
    raw_messages = operation.get("message")
    if raw_messages is not None:
        parsed, message_truncated = _async_message_collection(document, raw_messages, limit=limit)
        messages.extend(parsed)
        truncated = truncated or message_truncated
    raw_messages = operation.get("messages")
    if raw_messages is not None:
        parsed, message_truncated = _async_message_collection(document, raw_messages, limit=max(0, limit - len(messages)))
        messages.extend(parsed)
        truncated = truncated or message_truncated
    bindings, bindings_truncated = _mapping_keys(operation.get("bindings"))
    security, security_truncated = _security_names(operation.get("security"))
    truncated = truncated or bindings_truncated or security_truncated
    return (
        {
            "name": bounded_text(name, 256),
            "operation_id": bounded_text(operation.get("operationId"), 256),
            "action": bounded_text(operation.get("action") or default_action, 64),
            "title": bounded_text(operation.get("title"), 256),
            "summary": bounded_text(operation.get("summary"), 512),
            "security": security,
            "bindings": bindings,
            "messages": messages,
        },
        truncated,
    )


def inspect_asyncapi(arguments: Mapping[str, Any], workspace: Path) -> Mapping[str, Any]:
    text, source = load_text_input(
        arguments,
        workspace,
        max_bytes=API_TEXT_LIMIT,
        label="AsyncAPI document",
    )
    limit = bounded_int(arguments, "limit", default=500, minimum=1, maximum=API_NODE_LIMIT)
    document = _structured_document(text, "AsyncAPI document")
    if not document.get("asyncapi"):
        raise CapabilityArgumentError("AsyncAPI document requires an asyncapi version")
    channels_raw = document.get("channels")
    if channels_raw is not None and not isinstance(channels_raw, Mapping):
        raise CapabilityArgumentError("AsyncAPI channels must be an object")
    servers_raw = document.get("servers")
    if servers_raw is not None and not isinstance(servers_raw, Mapping):
        raise CapabilityArgumentError("AsyncAPI servers must be an object")
    truncated = False
    servers: list[dict[str, Any]] = []
    for index, (name, raw) in enumerate((servers_raw or {}).items()):
        if index % 128 == 0:
            raise_if_deadline_expired()
        if len(servers) >= limit:
            truncated = True
            break
        server = _resolve_ref(document, raw)
        if not isinstance(server, Mapping):
            continue
        variable_names, variables_truncated = _mapping_keys(
            server.get("variables"),
            limit=limit,
        )
        bindings, bindings_truncated = _mapping_keys(
            server.get("bindings"),
            limit=limit,
        )
        server_security, server_security_truncated = _security_names(
            server.get("security")
        )
        servers.append(
            {
                "name": bounded_text(name, 256),
                "url": safe_url(server.get("url"), 1024),
                "protocol": bounded_text(server.get("protocol"), 128),
                "protocol_version": bounded_text(server.get("protocolVersion"), 128),
                "security": server_security,
                "variable_names": variable_names,
                "bindings": bindings,
            }
        )
        truncated = bool(
            truncated
            or variables_truncated
            or bindings_truncated
            or server_security_truncated
        )
    channel_rows: list[dict[str, Any]] = []
    for index, (channel_name, raw_channel) in enumerate((channels_raw or {}).items()):
        if index % 128 == 0:
            raise_if_deadline_expired()
        if len(channel_rows) >= limit:
            truncated = True
            break
        channel = _resolve_ref(document, raw_channel)
        if not isinstance(channel, Mapping):
            continue
        address = bounded_text(channel.get("address") or channel_name, 1024)
        operations: list[dict[str, Any]] = []
        for field, action in (("publish", "send"), ("subscribe", "receive")):
            if field in channel:
                parsed, op_truncated = _async_operation(
                    document, field, channel.get(field), default_action=action, limit=32
                )
                operations.append(parsed)
                truncated = truncated or op_truncated
        parameter_names, parameters_truncated = _mapping_keys(
            channel.get("parameters"),
            limit=limit,
        )
        channel_bindings, bindings_truncated = _mapping_keys(
            channel.get("bindings"),
            limit=limit,
        )
        channel_servers, channel_servers_truncated = _reference_list(
            channel.get("servers")
        )
        truncated = bool(
            truncated
            or parameters_truncated
            or bindings_truncated
            or channel_servers_truncated
        )
        channel_rows.append(
            {
                "name": bounded_text(channel_name, 512),
                "address": address,
                "title": bounded_text(channel.get("title"), 256),
                "summary": bounded_text(channel.get("summary"), 512),
                "servers": channel_servers,
                "parameter_names": parameter_names,
                "bindings": channel_bindings,
                "operations": operations,
            }
        )
    top_operations: list[dict[str, Any]] = []
    raw_operations = document.get("operations")
    if raw_operations is not None:
        if not isinstance(raw_operations, Mapping):
            raise CapabilityArgumentError("AsyncAPI operations must be an object")
        for index, (name, raw) in enumerate(raw_operations.items()):
            if len(top_operations) >= limit:
                truncated = True
                break
            parsed, op_truncated = _async_operation(
                document, str(name), raw, default_action="unknown", limit=32
            )
            resolved = _resolve_ref(document, raw)
            if isinstance(resolved, Mapping):
                parsed["channel"] = _reference_label(resolved.get("channel"))
            top_operations.append(parsed)
            truncated = truncated or op_truncated
    components = document.get("components") if isinstance(document.get("components"), Mapping) else {}
    security_schemes = components.get("securitySchemes") if isinstance(components.get("securitySchemes"), Mapping) else {}
    scheme_items = sorted(security_schemes.items(), key=lambda item: str(item[0]))
    if len(scheme_items) > limit:
        truncated = True
    schemes: list[dict[str, Any]] = []
    for name, raw in scheme_items[:limit]:
        flows, flows_truncated = (
            _mapping_keys(raw.get("flows"), limit=limit)
            if isinstance(raw, Mapping)
            else ([], False)
        )
        truncated = truncated or flows_truncated
        schemes.append(
            {
                "name": bounded_text(name, 256),
                "type": bounded_text(raw.get("type"), 128) if isinstance(raw, Mapping) else "",
                "scheme": bounded_text(raw.get("scheme"), 128) if isinstance(raw, Mapping) else "",
                "in": bounded_text(raw.get("in"), 64) if isinstance(raw, Mapping) else "",
                "flows": flows,
            }
        )
    component_message_names, component_messages_truncated = _mapping_keys(
        components.get("messages"),
        limit=limit,
    )
    component_schema_names, component_schemas_truncated = _mapping_keys(
        components.get("schemas"),
        limit=limit,
    )
    truncated = bool(
        truncated
        or component_messages_truncated
        or component_schemas_truncated
    )
    return {
        "kind": "api_asyncapi",
        "status": "ok",
        "summary": (
            f"AsyncAPI {bounded_text(document.get('asyncapi'), 32)} defines "
            f"{len(servers)} server(s), {len(channel_rows)} channel(s) and "
            f"{len(top_operations)} top-level operation(s)"
        ),
        "payload": {
            "source": source,
            "version": bounded_text(document.get("asyncapi"), 32),
            "id": bounded_text(document.get("id"), 512),
            "default_content_type": bounded_text(document.get("defaultContentType"), 128),
            "servers": servers,
            "channels": channel_rows,
            "operations": top_operations,
            "components": {
                "message_names": component_message_names,
                "schema_names": component_schema_names,
                "security_schemes": schemes,
            },
            "limits": {
                "nodes": limit,
                "messages_per_operation": 32,
                "mapping_keys": limit,
            },
            "truncated": truncated,
        },
    }


def build_api_contract_pack(workspace: Path) -> CapabilityPack:
    def openapi_handler(arguments, task, provider):
        del task, provider
        return inspect_openapi_diff(arguments, workspace)

    def asyncapi_handler(arguments, task, provider):
        del task, provider
        return inspect_asyncapi(arguments, workspace)

    def proto_handler(arguments, task, provider):
        del task, provider
        return inspect_proto(arguments, workspace)

    return CapabilityPack(
        CapabilityPackDefinition(
            pack_id="api-contract",
            domains=("api", "openapi", "asyncapi", "grpc", "schema"),
            description="Bounded OpenAPI diff, AsyncAPI and gRPC proto schema-contract inspection.",
            capabilities=(
                descriptor(
                    "api.openapi.diff",
                    ("api", "openapi", "schema", "contract-diff"),
                    "Compare baseline and candidate OpenAPI/Swagger documents and project operation, parameter, body, response, security and schema change facts.",
                    input_schema={
                        "baseline_path": {"type": "string", "required": True},
                        "candidate_path": {"type": "string", "required": True},
                        "limit": {"type": "integer", "required": False, "minimum": 1, "maximum": API_NODE_LIMIT},
                    },
                ),
                descriptor(
                    "api.asyncapi.inspect",
                    ("api", "asyncapi", "websocket", "events", "schema"),
                    "Parse AsyncAPI servers, channels, operations, messages, payload/header schemas, security schemes and bindings.",
                    input_schema={
                        "path": {"type": "string", "required": False},
                        "data": {"type": "string", "required": False},
                        "limit": {"type": "integer", "required": False, "minimum": 1, "maximum": API_NODE_LIMIT},
                    },
                ),
                descriptor(
                    "api.grpc.proto.inspect",
                    ("api", "grpc", "proto", "schema"),
                    "Parse gRPC proto services, RPC streaming/HTTP annotations, message fields/oneof/map types, enums, packages and imports.",
                    input_schema={
                        "path": {"type": "string", "required": False},
                        "data": {"type": "string", "required": False},
                        "limit": {"type": "integer", "required": False, "minimum": 1, "maximum": API_NODE_LIMIT},
                    },
                ),
            ),
        ),
        {},
        capability_handlers={
            "api.openapi.diff": {CapabilityProviderKind.PYTHON_RUNTIME: openapi_handler},
            "api.asyncapi.inspect": {CapabilityProviderKind.PYTHON_RUNTIME: asyncapi_handler},
            "api.grpc.proto.inspect": {CapabilityProviderKind.PYTHON_RUNTIME: proto_handler},
        },
    )
