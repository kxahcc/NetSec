from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from netsec_runtime_v3_contracts import (
    CapabilityPackDefinition,
    CapabilityProviderKind,
)

from agent.kernel.arguments import CapabilityArgumentError
from agent.tools.capability_pack_support import (
    TEXT_INPUT_LIMIT,
    bounded_int,
    descriptor,
    load_text_input,
)
from agent.tools.capability_packs import CapabilityPack
from agent.kernel.execution_limits import raise_if_deadline_expired


TERRAFORM_PLAN_KINDS = {"create", "update", "delete", "replace", "read", "noop"}


def _mapping_field(
    payload: Mapping[str, Any],
    name: str,
) -> Mapping[str, Any]:
    value = payload.get(name)
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise CapabilityArgumentError(f"Terraform {name} must be an object")
    return value


def _mapping_list_field(
    payload: Mapping[str, Any],
    name: str,
) -> list[Mapping[str, Any]]:
    raw = payload.get(name)
    if raw is None:
        return []
    if not isinstance(raw, (list, tuple)):
        raise CapabilityArgumentError(f"Terraform {name} must be an array")
    rows: list[Mapping[str, Any]] = []
    for index, item in enumerate(raw):
        if index % 256 == 0:
            raise_if_deadline_expired()
        if not isinstance(item, Mapping):
            raise CapabilityArgumentError(
                f"Terraform {name}[{index}] must be an object"
            )
        rows.append(item)
    return rows


def _changed_paths(
    before: Any,
    after: Any,
    *,
    prefix: str = "",
    depth: int = 0,
) -> list[str]:
    if before == after:
        return []
    if not isinstance(before, Mapping) or not isinstance(after, Mapping) or depth >= 4:
        return [prefix or "*"]
    paths: list[str] = []
    for key in sorted(set(before) | set(after), key=str):
        child_prefix = f"{prefix}.{key}" if prefix else str(key)
        before_value = before.get(key)
        after_value = after.get(key)
        if before_value == after_value:
            continue
        if isinstance(before_value, Mapping) and isinstance(after_value, Mapping):
            nested = _changed_paths(
                before_value,
                after_value,
                prefix=child_prefix,
                depth=depth + 1,
            )
            paths.extend(nested or [child_prefix])
        else:
            paths.append(child_prefix)
    return paths


def _sensitive_paths(value: Any, *, prefix: str = "", depth: int = 0) -> list[str]:
    if not isinstance(value, Mapping) or depth >= 4:
        return []
    paths: list[str] = []
    for key, child in value.items():
        path = f"{prefix}.{key}" if prefix else str(key)
        if child is True:
            paths.append(path)
        elif isinstance(child, Mapping):
            paths.extend(_sensitive_paths(child, prefix=path, depth=depth + 1))
    return paths


def _action_name(actions: Sequence[Any]) -> str:
    normalized = tuple(str(item).casefold() for item in actions)
    if normalized == ("delete", "create"):
        return "replace"
    if len(normalized) == 1 and normalized[0] in TERRAFORM_PLAN_KINDS:
        return normalized[0]
    return "+".join(normalized) or "unknown"


def _output_summary(outputs: Any, *, limit: int) -> list[dict[str, Any]]:
    if not isinstance(outputs, Mapping):
        return []
    rows: list[dict[str, Any]] = []
    for name in sorted(outputs, key=str)[:limit]:
        value = outputs.get(name)
        if isinstance(value, Mapping):
            rows.append(
                {
                    "name": str(name),
                    "sensitive": bool(value.get("sensitive", False)),
                    "value_present": "value" in value,
                }
            )
        else:
            rows.append(
                {
                    "name": str(name),
                    "sensitive": False,
                    "value_present": value is not None,
                }
            )
    return rows


def _parse_plan_log(payload: Mapping[str, Any], *, limit: int) -> dict[str, Any]:
    planned_values = _mapping_field(payload, "planned_values")
    outputs = _mapping_field(planned_values, "outputs")
    changes = _mapping_list_field(payload, "resource_changes")
    resources: list[dict[str, Any]] = []
    action_counts: dict[str, int] = {}
    action_types: dict[str, int] = {}
    module_addresses: set[str] = set()
    for index, item in enumerate(changes):
        if index % 256 == 0:
            raise_if_deadline_expired()
        raw_change = item.get("change")
        if raw_change is not None and not isinstance(raw_change, Mapping):
            raise CapabilityArgumentError("Terraform change must be an object")
        change = raw_change or {}
        raw_actions = change.get("actions")
        if raw_actions is not None and not isinstance(raw_actions, (list, tuple)):
            raise CapabilityArgumentError("Terraform change.actions must be an array")
        actions = [str(action) for action in raw_actions or ()]
        action_name = _action_name(actions)
        action_counts[action_name] = action_counts.get(action_name, 0) + 1
        resource_type = str(item.get("type") or "")
        action_types[resource_type] = action_types.get(resource_type, 0) + 1
        module = str(item.get("module_address") or "")
        if module:
            module_addresses.add(module)
        if len(resources) >= limit:
            continue
        before = change.get("before")
        after = change.get("after")
        sensitive = sorted(
            {
                *_sensitive_paths(change.get("before_sensitive")),
                *_sensitive_paths(change.get("after_sensitive")),
            }
        )[:limit]
        resources.append(
            {
                "address": str(item.get("address") or ""),
                "module_address": module,
                "mode": str(item.get("mode") or ""),
                "type": resource_type,
                "name": str(item.get("name") or ""),
                "provider": str(item.get("provider_name") or ""),
                "actions": actions,
                "action": action_name,
                "changed_paths": sorted(set(_changed_paths(before, after)))[:limit],
                "sensitive_paths": sensitive,
                "replace_paths": list(change.get("replace_paths") or ())[:limit],
                "deposed": str(item.get("deposed") or ""),
            }
        )
    return {
        "format": "terraform_plan_json",
        "format_version": str(payload.get("format_version") or ""),
        "terraform_version": str(payload.get("terraform_version") or ""),
        "resource_count": len(changes),
        "resources": resources,
        "resource_truncated": len(changes) > len(resources),
        "action_counts": dict(sorted(action_counts.items())),
        "resource_type_counts": dict(sorted(action_types.items())),
        "module_addresses": sorted(module_addresses)[:limit],
        "outputs": _output_summary(outputs, limit=limit),
        "truncated": len(changes) > len(resources),
    }


def _parse_state(payload: Mapping[str, Any], *, limit: int) -> dict[str, Any]:
    outputs = _mapping_field(payload, "outputs")
    resources = _mapping_list_field(payload, "resources")
    rows: list[dict[str, Any]] = []
    resource_types: dict[str, int] = {}
    providers: set[str] = set()
    for index, item in enumerate(resources):
        if index % 256 == 0:
            raise_if_deadline_expired()
        resource_type = str(item.get("type") or "")
        resource_types[resource_type] = resource_types.get(resource_type, 0) + 1
        provider = str(item.get("provider") or "")
        if provider:
            providers.add(provider)
        if len(rows) >= limit:
            continue
        raw_instances = item.get("instances")
        if raw_instances is not None and not isinstance(raw_instances, (list, tuple)):
            raise CapabilityArgumentError("Terraform instances must be an array")
        instance_rows = raw_instances or ()
        if any(not isinstance(instance, Mapping) for instance in instance_rows):
            raise CapabilityArgumentError(
                "Terraform instances must contain only objects"
            )
        instances: list[dict[str, Any]] = []
        for instance in instance_rows[:limit]:
            instances.append(
                {
                    "index_key": instance.get("index_key"),
                    "schema_version": instance.get("schema_version"),
                    "dependency_count": len(instance.get("dependencies") or ()),
                    "sensitive_attribute_paths": sorted(
                        set(_sensitive_paths(instance.get("sensitive_attributes")))
                    )[:limit],
                    "has_private_attributes": bool(instance.get("private")),
                    "status": str(instance.get("status") or ""),
                }
            )
        rows.append(
            {
                "module": str(item.get("module") or ""),
                "mode": str(item.get("mode") or ""),
                "type": resource_type,
                "name": str(item.get("name") or ""),
                "provider": provider,
                "instance_count": len(instance_rows),
                "instances": instances,
            }
        )
    return {
        "format": "terraform_state_json",
        "terraform_version": str(payload.get("terraform_version") or ""),
        "resource_count": len(resources),
        "resources": rows,
        "resource_truncated": len(resources) > len(rows),
        "resource_type_counts": dict(sorted(resource_types.items())),
        "providers": sorted(providers)[:limit],
        "outputs": _output_summary(outputs, limit=limit),
        "truncated": len(resources) > len(rows),
    }


def inspect_terraform(
    arguments: Mapping[str, Any],
    workspace: Path,
) -> Mapping[str, Any]:
    text, source = load_text_input(
        arguments,
        workspace,
        max_bytes=TEXT_INPUT_LIMIT,
        label="Terraform JSON",
    )
    limit = bounded_int(arguments, "limit", default=250, minimum=1, maximum=1000)
    try:
        document = json.loads(text)
    except ValueError as exc:
        raise CapabilityArgumentError("Terraform input must be valid JSON") from exc
    if not isinstance(document, Mapping):
        raise CapabilityArgumentError("Terraform JSON root must be an object")
    if "planned_values" in document or "resource_changes" in document:
        model = _parse_plan_log(document, limit=limit)
    elif "resources" in document:
        model = _parse_state(document, limit=limit)
    else:
        raise CapabilityArgumentError(
            "JSON is neither a Terraform plan nor Terraform state"
        )
    model["source"] = source
    if model["format"] == "terraform_plan_json":
        counts = model["action_counts"]
        summary = (
            f"Terraform plan: {counts.get('create', 0)} create, "
            f"{counts.get('update', 0)} update, {counts.get('delete', 0)} delete, "
            f"{counts.get('replace', 0)} replace"
        )
    else:
        summary = f"Terraform state: {model['resource_count']} resource(s)"
    return {
        "kind": "cloud_terraform",
        "status": "ok",
        "summary": summary,
        "payload": model,
    }


def build_cloud_iac_pack(workspace: Path) -> CapabilityPack:
    def handler(arguments, task, provider):
        del task, provider
        return inspect_terraform(arguments, workspace)

    return CapabilityPack(
        CapabilityPackDefinition(
            pack_id="cloud-iac",
            domains=("cloud", "iac", "terraform", "infrastructure"),
            description="Declarative Terraform plan/state inspection without executing infrastructure commands.",
            capabilities=(
                descriptor(
                    "cloud.terraform.inspect",
                    ("cloud", "iac", "terraform"),
                    "Summarize Terraform JSON plan or state resources, actions, changed attribute names, outputs and sensitivity without exposing raw values.",
                    input_schema={
                        "path": {"type": "string", "required": False},
                        "data": {"type": "string", "required": False},
                        "limit": {"type": "integer", "required": False, "minimum": 1, "maximum": 1000},
                    },
                ),
            ),
        ),
        {},
        capability_handlers={
            "cloud.terraform.inspect": {
                CapabilityProviderKind.PYTHON_RUNTIME: handler,
            }
        },
    )
