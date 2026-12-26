"""Generic Runtime V3 execution adapter for operator-declared CLI tools."""

from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from netsec_runtime_v3_contracts import (
    CapabilityDescriptor,
    CapabilityPackDefinition,
    CapabilityProviderKind,
    EffectClass,
    ExternalCliArgumentSpec,
    ExternalCliResultProjection,
    ExternalCliToolSpec,
)

from agent.kernel.errors import ToolTimeoutError
from agent.tools.capability_packs import CapabilityPack


MAX_EXTERNAL_ARGV = 160
MAX_EXTERNAL_ARGV_CHARS = 32_000
MAX_PROJECTED_ITEMS = 256
_MISSING = object()
_COVERAGE_STATES = frozenset(
    {"observed", "observed_negative", "unknown", "blocked", "unavailable"}
)


class _ProjectionRowError(ValueError):
    pass


def _lookup_json_path(value: Any, path: str) -> Any:
    current = value
    for part in (path or "").split("."):
        if not part:
            continue
        if not isinstance(current, Mapping) or part not in current:
            return _MISSING
        current = current[part]
    return current


def _bounded_json(value: Any, *, depth: int = 0) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return value[:2000]
    if depth >= 4:
        return "[bounded]"
    if isinstance(value, Mapping):
        return {
            str(key)[:120]: _bounded_json(item, depth=depth + 1)
            for key, item in list(value.items())[:64]
        }
    if isinstance(value, (list, tuple)):
        return [_bounded_json(item, depth=depth + 1) for item in value[:64]]
    return str(value)[:2000]


def _bounded_mapping(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        return {}
    bounded = _bounded_json(value)
    return dict(bounded) if isinstance(bounded, Mapping) else {}


def _confidence(value: Any, *, label: str, errors: list[str]) -> float | None:
    if value is _MISSING or value is None or value == "":
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        errors.append(f"{label}: confidence must be a number in [0, 1]")
        return None
    numeric = float(value)
    if numeric < 0.0 or numeric > 1.0:
        errors.append(f"{label}: confidence is outside [0, 1]")
        return None
    return numeric


def _section_items(
    root: Any,
    items_path: str,
    *,
    label: str,
    errors: list[str],
) -> tuple[list[Any], bool]:
    value = _lookup_json_path(root, items_path)
    if value is _MISSING:
        return [], False
    if isinstance(value, Mapping):
        return [value], False
    if not isinstance(value, (list, tuple)):
        errors.append(f"{label}: items_path did not resolve to an object or array")
        return [], False
    items = list(value)
    return items[:MAX_PROJECTED_ITEMS], len(items) > MAX_PROJECTED_ITEMS


def _project_field(item: Mapping[str, Any], constant: str, path: str) -> Any:
    if str(constant or "").strip():
        return str(constant).strip()
    if not path:
        return _MISSING
    return _lookup_json_path(item, path)


def _required_text(
    item: Mapping[str, Any],
    *,
    constant: str,
    path: str,
    label: str,
    max_length: int = 2000,
) -> str:
    value = _project_field(item, constant, path)
    if value is _MISSING or value is None:
        raise _ProjectionRowError(f"{label} is missing")
    text = str(value).strip()
    if not text:
        raise _ProjectionRowError(f"{label} is empty")
    return text[:max_length]


def project_external_cli_result(
    projection: ExternalCliResultProjection,
    parsed: Any,
) -> dict[str, Any]:
    """Apply a bounded declarative mapping from parsed CLI JSON to result entities."""

    errors: list[str] = []
    result: dict[str, Any] = {
        "assets": [],
        "coverage": [],
        "signals": [],
        "relations": [],
        "errors": errors,
        "truncated": False,
    }
    root = _lookup_json_path(parsed, projection.root_path)
    if root is _MISSING:
        errors.append(f"result_projection.root_path not found: {projection.root_path}")
        return result

    asset_spec = projection.assets
    items, truncated = _section_items(
        root, asset_spec.items_path, label="assets", errors=errors
    )
    result["truncated"] = bool(result["truncated"] or truncated)
    for index, item in enumerate(items):
        if not isinstance(item, Mapping):
            errors.append(f"assets[{index}]: row is not an object")
            continue
        try:
            asset_type = _required_text(
                item,
                constant=asset_spec.asset_type,
                path=asset_spec.asset_type_path,
                label="asset_type",
                max_length=80,
            )
            value = _required_text(
                item,
                constant="",
                path=asset_spec.value_path,
                label="value",
                max_length=2000,
            )
        except _ProjectionRowError as exc:
            errors.append(f"assets[{index}]: {exc}")
            continue
        result["assets"].append(
            {
                "asset_type": asset_type,
                "value": value,
                "attributes": _bounded_mapping(
                    _lookup_json_path(item, asset_spec.attributes_path)
                ),
                "confidence": _confidence(
                    _lookup_json_path(item, asset_spec.confidence_path),
                    label=f"assets[{index}]",
                    errors=errors,
                ),
            }
        )

    coverage_spec = projection.coverage
    items, truncated = _section_items(
        root, coverage_spec.items_path, label="coverage", errors=errors
    )
    result["truncated"] = bool(result["truncated"] or truncated)
    for index, item in enumerate(items):
        if not isinstance(item, Mapping):
            errors.append(f"coverage[{index}]: row is not an object")
            continue
        try:
            surface = _required_text(
                item,
                constant=coverage_spec.surface,
                path=coverage_spec.surface_path,
                label="surface",
                max_length=100,
            )
            subject = _required_text(
                item,
                constant="",
                path=coverage_spec.subject_path,
                label="subject",
                max_length=2000,
            )
            state = _required_text(
                item,
                constant=coverage_spec.state,
                path=coverage_spec.state_path,
                label="state",
                max_length=40,
            )
            if state not in _COVERAGE_STATES:
                raise _ProjectionRowError(f"state is not declared: {state}")
        except _ProjectionRowError as exc:
            errors.append(f"coverage[{index}]: {exc}")
            continue
        summary = _lookup_json_path(item, coverage_spec.summary_path)
        result["coverage"].append(
            {
                "surface": surface,
                "subject": subject,
                "state": state,
                "summary": "" if summary is _MISSING else str(summary)[:2000],
                "details": _bounded_mapping(
                    _lookup_json_path(item, coverage_spec.details_path)
                ),
            }
        )

    signal_spec = projection.signals
    items, truncated = _section_items(
        root, signal_spec.items_path, label="signals", errors=errors
    )
    result["truncated"] = bool(result["truncated"] or truncated)
    for index, item in enumerate(items):
        if not isinstance(item, Mapping):
            errors.append(f"signals[{index}]: row is not an object")
            continue
        try:
            signal_type = _required_text(
                item,
                constant=signal_spec.signal_type,
                path=signal_spec.signal_type_path,
                label="signal_type",
                max_length=120,
            )
        except _ProjectionRowError as exc:
            errors.append(f"signals[{index}]: {exc}")
            continue
        summary = _lookup_json_path(item, signal_spec.summary_path)
        result["signals"].append(
            {
                "signal_type": signal_type,
                "summary": "" if summary is _MISSING else str(summary)[:2000],
                "details": _bounded_mapping(
                    _lookup_json_path(item, signal_spec.details_path)
                ),
                "confidence": _confidence(
                    _lookup_json_path(item, signal_spec.confidence_path),
                    label=f"signals[{index}]",
                    errors=errors,
                ),
            }
        )

    relation_spec = projection.relations
    items, truncated = _section_items(
        root, relation_spec.items_path, label="relations", errors=errors
    )
    result["truncated"] = bool(result["truncated"] or truncated)
    for index, item in enumerate(items):
        if not isinstance(item, Mapping):
            errors.append(f"relations[{index}]: row is not an object")
            continue
        try:
            relation_type = _required_text(
                item,
                constant=relation_spec.relation_type,
                path=relation_spec.relation_type_path,
                label="relation_type",
                max_length=120,
            )
            source_type = _required_text(
                item,
                constant=relation_spec.source_type,
                path=relation_spec.source_type_path,
                label="source_type",
                max_length=80,
            )
            source_value = _required_text(
                item,
                constant="",
                path=relation_spec.source_value_path,
                label="source_value",
                max_length=2000,
            )
            target_type = _required_text(
                item,
                constant=relation_spec.target_type,
                path=relation_spec.target_type_path,
                label="target_type",
                max_length=80,
            )
            target_value = _required_text(
                item,
                constant="",
                path=relation_spec.target_value_path,
                label="target_value",
                max_length=2000,
            )
        except _ProjectionRowError as exc:
            errors.append(f"relations[{index}]: {exc}")
            continue
        result["relations"].append(
            {
                "relation_type": relation_type,
                "source_type": source_type,
                "source_value": source_value,
                "target_type": target_type,
                "target_value": target_value,
                "attributes": _bounded_mapping(
                    _lookup_json_path(item, relation_spec.attributes_path)
                ),
                "confidence": _confidence(
                    _lookup_json_path(item, relation_spec.confidence_path),
                    label=f"relations[{index}]",
                    errors=errors,
                ),
            }
        )
    return result


def _argument_error(name: str, message: str) -> ValueError:
    return ValueError(f"external CLI argument {name!r} {message}")


def _stringify_scalar(
    argument: ExternalCliArgumentSpec,
    value: Any,
) -> str:
    if isinstance(value, (Mapping, list, tuple)) or value is None:
        raise _argument_error(argument.name, "must be a scalar value")
    if isinstance(value, bool) and argument.type != "boolean":
        raise _argument_error(argument.name, "must not be boolean")
    if argument.type in {"integer", "number"} and (
        isinstance(value, bool) or not isinstance(value, (int, float))
    ):
        raise _argument_error(argument.name, f"must be {argument.type}")
    if argument.type == "string" and not isinstance(value, str):
        raise _argument_error(argument.name, "must be a string")
    return str(value)


def build_external_cli_argv(
    tool: ExternalCliToolSpec,
    arguments: Mapping[str, Any],
) -> list[str]:
    """Map validated capability arguments onto argv without a shell boundary."""

    argv = list(tool.command)
    if tool.invocation_mode == "argv":
        unknown = sorted(
            str(name) for name in arguments if str(name) != "argv"
        )
        if unknown:
            raise ValueError("undeclared external CLI arguments: " + ",".join(unknown))
        raw = arguments.get("argv", ())
        if raw is None:
            raw = ()
        if not isinstance(raw, (list, tuple)):
            raise _argument_error("argv", "must be an array of strings")
        for index, item in enumerate(raw):
            if not isinstance(item, str):
                raise _argument_error("argv", f"item {index} must be a string")
            if "\x00" in item:
                raise _argument_error("argv", f"item {index} must not contain NUL")
            argv.append(item)
        if len(argv) > MAX_EXTERNAL_ARGV:
            raise ValueError("external CLI argv exceeds the argument count limit")
        if sum(len(item) for item in argv) > MAX_EXTERNAL_ARGV_CHARS:
            raise ValueError("external CLI argv exceeds the character limit")
        return argv

    declared = {argument.name for argument in tool.arguments}
    unknown = sorted(str(name) for name in arguments if str(name) not in declared)
    if unknown:
        raise ValueError("undeclared external CLI arguments: " + ",".join(unknown))
    for argument in tool.arguments:
        present = argument.name in arguments and arguments[argument.name] is not None
        if not present:
            if argument.required:
                raise _argument_error(argument.name, "is required")
            continue
        value = arguments[argument.name]
        if argument.mode == "switch":
            if not isinstance(value, bool):
                raise _argument_error(argument.name, "must be boolean")
            if value:
                argv.append(argument.flag)
            continue
        if argument.mode == "positional":
            argv.append(_stringify_scalar(argument, value))
            continue
        if argument.mode == "repeat":
            if not isinstance(value, (list, tuple)):
                raise _argument_error(argument.name, "must be an array")
            if argument.required and not value:
                raise _argument_error(argument.name, "must contain at least one value")
            for item in value:
                if argument.items_type == "string" and not isinstance(item, str):
                    raise _argument_error(argument.name, "array items must be strings")
                if argument.items_type == "integer" and (
                    isinstance(item, bool) or not isinstance(item, int)
                ):
                    raise _argument_error(argument.name, "array items must be integers")
                if argument.items_type == "number" and (
                    isinstance(item, bool) or not isinstance(item, (int, float))
                ):
                    raise _argument_error(argument.name, "array items must be numbers")
                argv.extend((argument.flag, str(item)))
            continue
        if argument.mode == "json":
            if not isinstance(value, Mapping):
                raise _argument_error(argument.name, "must be an object")
            argv.extend(
                (
                    argument.flag,
                    json.dumps(
                        dict(value),
                        ensure_ascii=False,
                        sort_keys=True,
                        separators=(",", ":"),
                    ),
                )
            )
            continue
        argv.extend((argument.flag, _stringify_scalar(argument, value)))
    if len(argv) > MAX_EXTERNAL_ARGV:
        raise ValueError("external CLI argv exceeds the argument count limit")
    if sum(len(item) for item in argv) > MAX_EXTERNAL_ARGV_CHARS:
        raise ValueError("external CLI argv exceeds the character limit")
    return argv


def _external_cli_handler(
    tool: ExternalCliToolSpec,
    *,
    runner: Any,
    workspace: Path,
):
    def handler(
        arguments: Mapping[str, Any],
        task: Any,
        provider: CapabilityProviderKind,
    ) -> Mapping[str, Any]:
        del task, provider
        if runner is None:
            return {
                "kind": "external_cli_result",
                "status": "error",
                "error_code": "capability_unavailable",
                "summary": "the selected environment has no process runner for external CLI tools",
                "payload": {
                    "capability_id": tool.capability_id,
                    "executable": tool.command[0],
                    "invocation_mode": tool.invocation_mode,
                    "exit_code": None,
                },
            }
        try:
            argv = build_external_cli_argv(tool, arguments)
        except ValueError as exc:
            return {
                "kind": "external_cli_result",
                "status": "error",
                "error_code": "invalid_argument",
                "summary": str(exc),
                "payload": {
                    "capability_id": tool.capability_id,
                    "executable": tool.command[0],
                    "invocation_mode": tool.invocation_mode,
                    "exit_code": None,
                },
            }
        cwd = workspace
        if tool.working_directory:
            cwd = (workspace / tool.working_directory).resolve()
            try:
                cwd.relative_to(workspace.resolve())
            except ValueError:
                return {
                    "kind": "external_cli_result",
                    "status": "error",
                    "error_code": "invalid_argument",
                    "summary": "external CLI working directory escaped the task workspace",
                    "payload": {
                        "capability_id": tool.capability_id,
                        "executable": tool.command[0],
                        "invocation_mode": tool.invocation_mode,
                        "exit_code": None,
                    },
                }
        try:
            result = runner.run(argv, cwd=str(cwd))
        except ToolTimeoutError as exc:
            return {
                "kind": "external_cli_result",
                "status": "error",
                "error_code": "timeout",
                "retryable": True,
                "summary": str(exc),
                "payload": {
                    "capability_id": tool.capability_id,
                    "executable": tool.command[0],
                    "invocation_mode": tool.invocation_mode,
                    "exit_code": None,
                    "timed_out": True,
                    "stdout": exc.stdout,
                    "stderr": exc.stderr,
                    "partial_output": bool(exc.stdout or exc.stderr),
                    "stdout_truncated": exc.stdout_truncated,
                    "stderr_truncated": exc.stderr_truncated,
                },
            }
        except (OSError, ValueError) as exc:
            return {
                "kind": "external_cli_result",
                "status": "error",
                "error_code": "transport_error",
                "summary": f"external CLI failed to start: {type(exc).__name__}: {exc}",
                "payload": {
                    "capability_id": tool.capability_id,
                    "executable": tool.command[0],
                    "invocation_mode": tool.invocation_mode,
                    "exit_code": None,
                    "timed_out": bool(getattr(exc, "timed_out", False)),
                },
            }
        payload: dict[str, Any] = {
            "capability_id": tool.capability_id,
            "executable": tool.command[0],
            "invocation_mode": tool.invocation_mode,
            "exit_code": int(result.exit_code),
            "stdout": result.stdout,
            "stderr": result.stderr,
            "timed_out": bool(getattr(result, "timed_out", False)),
            "stdout_truncated": bool(
                getattr(result, "stdout_truncated", False)
            ),
            "stderr_truncated": bool(
                getattr(result, "stderr_truncated", False)
            ),
            "output_mode": tool.output_mode,
        }
        if tool.output_mode == "json" and result.stdout.strip():
            try:
                payload["parsed_json"] = json.loads(result.stdout)
            except json.JSONDecodeError as exc:
                payload["parse_error"] = str(exc)
        if tool.result_projection is not None:
            if "parsed_json" in payload:
                payload["projected_result"] = project_external_cli_result(
                    tool.result_projection,
                    payload["parsed_json"],
                )
                payload["truncated"] = bool(
                    payload.get("truncated")
                    or payload["projected_result"].get("truncated")
                )
            elif result.exit_code == 0 and result.stdout.strip():
                payload["projected_result"] = {
                    "assets": [],
                    "coverage": [],
                    "signals": [],
                    "relations": [],
                    "errors": ["external CLI output was not valid JSON"],
                    "truncated": False,
                }
        summary_source = result.stdout or result.stderr
        if result.exit_code == 0:
            summary = summary_source.strip()[:500] or "external CLI completed"
        else:
            failed = result.stderr or result.stdout or "no process output"
            summary = f"external CLI exited {result.exit_code}: {failed.strip()[:420]}"
        return {
            "kind": "external_cli_result",
            "status": "ok" if result.exit_code == 0 and not payload["timed_out"] else "error",
            "summary": summary,
            "payload": payload,
        }

    return handler


def _capability_descriptor(tool: ExternalCliToolSpec) -> CapabilityDescriptor:
    metadata: dict[str, Any] = {
        "binary": tool.command[0],
        "external_cli": True,
        "invocation_mode": tool.invocation_mode,
        "output_mode": tool.output_mode,
    }
    if tool.invocation_mode == "argv":
        metadata["raw_execution"] = True
    if tool.target_argument:
        metadata["target_argument"] = tool.target_argument
    return CapabilityDescriptor(
        capability_id=tool.capability_id,
        domains=tool.domains,
        description=tool.description,
        input_schema=tool.input_schema(),
        output_kinds=("external_cli_result",),
        effect_class=tool.effect_class,
        requires_scope=tool.requires_scope,
        scope_type=tool.scope_type,
        supports_cleanup=(tool.effect_class != EffectClass.READ_ONLY),
        provider_chain=(
            CapabilityProviderKind.CONTAINER_PROCESS,
            CapabilityProviderKind.NATIVE_PROCESS,
        ),
        risk=tool.risk,
        timeout_seconds=tool.timeout_seconds,
        cost_class="local",
        metadata=metadata,
    )


def build_external_cli_packs(
    tools: Sequence[ExternalCliToolSpec],
    *,
    runner: Any,
    workspace: Path,
) -> tuple[CapabilityPack, ...]:
    """Build declarative capability packs from enabled operator CLI tools."""

    grouped: dict[str, list[ExternalCliToolSpec]] = defaultdict(list)
    seen: set[str] = set()
    for tool in tools:
        if not tool.enabled:
            continue
        if tool.capability_id in seen:
            raise ValueError(f"duplicate external CLI capability: {tool.capability_id}")
        seen.add(tool.capability_id)
        grouped[tool.pack_id].append(tool)
    packs: list[CapabilityPack] = []
    for pack_id in sorted(grouped):
        pack_tools = tuple(sorted(grouped[pack_id], key=lambda item: item.capability_id))
        domains = tuple(sorted({domain for tool in pack_tools for domain in tool.domains}))
        handlers: dict[str, Mapping[CapabilityProviderKind, Any]] = {}
        for tool in pack_tools:
            handler = _external_cli_handler(tool, runner=runner, workspace=workspace)
            handlers[tool.capability_id] = {
                CapabilityProviderKind.CONTAINER_PROCESS: handler,
                CapabilityProviderKind.NATIVE_PROCESS: handler,
            }
        packs.append(
            CapabilityPack(
                CapabilityPackDefinition(
                    pack_id=pack_id,
                    domains=domains,
                    description="Operator-declared external CLI tools executed through the selected environment.",
                    capabilities=tuple(_capability_descriptor(tool) for tool in pack_tools),
                    metadata={
                        "external_cli": True,
                        "operator_configured": True,
                    },
                ),
                {},
                capability_handlers=handlers,
            )
        )
    return tuple(packs)


__all__ = [
    "build_external_cli_argv",
    "build_external_cli_packs",
    "project_external_cli_result",
]
