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
    ExternalCliArgumentSpec,
    ExternalCliToolSpec,
)

from agent.kernel.errors import ToolTimeoutError
from agent.tools.capability_packs import CapabilityPack


MAX_EXTERNAL_ARGV = 160
MAX_EXTERNAL_ARGV_CHARS = 32_000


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
                    "exit_code": None,
                },
            }
        try:
            result = runner.run(argv, cwd=str(workspace))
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
                    "exit_code": None,
                    "timed_out": True,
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
                    "exit_code": None,
                    "timed_out": bool(getattr(exc, "timed_out", False)),
                },
            }
        payload: dict[str, Any] = {
            "capability_id": tool.capability_id,
            "executable": tool.command[0],
            "exit_code": int(result.exit_code),
            "stdout": result.stdout,
            "stderr": result.stderr,
            "timed_out": bool(getattr(result, "timed_out", False)),
            "output_mode": tool.output_mode,
        }
        if tool.output_mode == "json" and result.stdout.strip():
            try:
                payload["parsed_json"] = json.loads(result.stdout)
            except json.JSONDecodeError as exc:
                payload["parse_error"] = str(exc)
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
        "output_mode": tool.output_mode,
    }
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
        supports_cleanup=False,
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
]
