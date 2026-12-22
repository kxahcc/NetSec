"""Structured normalization for execution, workspace and container results."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from typing import Any

from netsec_runtime_v3_contracts import (
    CapabilityAsset,
    CapabilityCoverage,
    CapabilityRelation,
    CapabilitySignal,
    Observation,
    bounded_text as _text,
    capability_asset as _asset,
    capability_coverage as _coverage,
    capability_signal as _signal,
)


_PROCESS_KINDS = frozenset(
    {
        "process",
        "process_result",
        "shell_result",
        "python_result",
        "quickjs_result",
    }
)
_CONTAINER_KINDS = frozenset({"container_dockerfile", "container_compose"})
_WORKSPACE_KINDS = frozenset({"source_file", "workspace_file", "workspace_patch"})


def is_workspace_result_kind(kind: str) -> bool:
    return (
        kind in _PROCESS_KINDS
        or kind in _WORKSPACE_KINDS
        or kind in _CONTAINER_KINDS
        or kind.startswith("workspace.git.")
    )


def _integer_or_none(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return None


def _content_projection(value: Any) -> tuple[int, str]:
    if isinstance(value, (bytes, bytearray)):
        payload = bytes(value)
        return len(payload), hashlib.sha256(payload).hexdigest()
    if isinstance(value, str):
        payload = value.encode("utf-8", errors="replace")
        return len(payload), hashlib.sha256(payload).hexdigest()
    return 0, ""


def _subject(observation: Observation, fallback: str) -> str:
    return _text(
        observation.target
        or observation.source_capability
        or fallback,
        1024,
    )


def _normalize_process(
    kind: str,
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[
    list[CapabilityAsset],
    list[CapabilityCoverage],
    list[CapabilitySignal],
    list[CapabilityRelation],
]:
    exit_code = _integer_or_none(payload.get("exit_code"))
    details = {
        "result_kind": kind,
        "status": _text(observation.status, 32),
        "exit_code": exit_code,
        "stdout_chars": len(str(payload.get("stdout") or "")),
        "stderr_chars": len(str(payload.get("stderr") or "")),
        "truncated": bool(payload.get("truncated")),
    }
    coverage = [
        _coverage(
            "process",
            _subject(observation, "workspace"),
            "observed",
            summary=observation.summary,
            details=details,
        )
    ]
    signals = [
        _signal(
            "process_result",
            summary=observation.summary,
            details=details,
        )
    ]
    return [], coverage, signals, []


def _normalize_source_file(
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[
    list[CapabilityAsset],
    list[CapabilityCoverage],
    list[CapabilitySignal],
    list[CapabilityRelation],
]:
    path = _text(
        payload.get("path")
        or observation.target
        or observation.source_capability
        or "source_file",
        1024,
    )
    exists = payload.get("exists")
    content_bytes, digest = _content_projection(payload.get("body"))
    if isinstance(payload.get("bytes"), int) and not isinstance(payload.get("bytes"), bool):
        content_bytes = max(0, int(payload["bytes"]))
    digest = _text(payload.get("sha256") or digest, 128)
    state = "unavailable" if exists is False else "observed"
    attributes = {
        "exists": exists is not False,
        "content_bytes": content_bytes,
        "sha256": digest,
        "truncated": bool(payload.get("truncated")),
    }
    assets = (
        [_asset("source_file", path, attributes=attributes)]
        if exists is not False
        else []
    )
    coverage = [
        _coverage(
            "source_file",
            path,
            state,
            summary=observation.summary,
            details=attributes,
        )
    ]
    signals = [
        _signal(
            "source_file_read",
            summary=observation.summary,
            details={"path": path, **attributes},
        )
    ]
    return assets, coverage, signals, []


def _normalize_workspace_change(
    kind: str,
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[
    list[CapabilityAsset],
    list[CapabilityCoverage],
    list[CapabilitySignal],
    list[CapabilityRelation],
]:
    path = _text(
        payload.get("path")
        or observation.target
        or observation.source_capability
        or "workspace",
        1024,
    )
    details = {
        "result_kind": kind,
        "path": path,
        "bytes": _integer_or_none(payload.get("bytes")),
        "hunks": _integer_or_none(payload.get("hunks")),
        "occurrences": _integer_or_none(payload.get("occurrences")),
        "sha256": _text(payload.get("sha256"), 128),
        "truncated": bool(payload.get("truncated")),
    }
    assets = [
        _asset(
            "source_file",
            path,
            attributes={
                key: value
                for key, value in details.items()
                if key != "result_kind" and value is not None
            },
        )
    ]
    coverage = [
        _coverage(
            "repair",
            path,
            "observed",
            summary=observation.summary,
            details=details,
        )
    ]
    signals = [
        _signal(
            "workspace_patch" if kind == "workspace_patch" else "workspace_file",
            summary=observation.summary,
            details=details,
        )
    ]
    return assets, coverage, signals, []


def _normalize_workspace_git(
    kind: str,
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[
    list[CapabilityAsset],
    list[CapabilityCoverage],
    list[CapabilitySignal],
    list[CapabilityRelation],
]:
    target = _text(
        payload.get("path")
        or observation.target
        or "workspace",
        1024,
    )
    exit_code = _integer_or_none(payload.get("exit_code"))
    details = {
        "result_kind": kind,
        "exit_code": exit_code,
        "stdout_chars": len(str(payload.get("stdout") or "")),
        "stderr_chars": len(str(payload.get("stderr") or "")),
        "truncated": bool(payload.get("truncated")),
    }
    assets = [
        _asset(
            "source_repository",
            target,
            attributes={
                "git_operation": kind.removeprefix("workspace.git."),
                "exit_code": exit_code,
                "truncated": details["truncated"],
            },
        )
    ]
    coverage = [
        _coverage(
            "source_git",
            target,
            "observed",
            summary=observation.summary,
            details=details,
        )
    ]
    signals = [
        _signal(
            "workspace_git_result",
            summary=observation.summary,
            details=details,
        )
    ]
    return assets, coverage, signals, []


def _normalize_container(
    kind: str,
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[
    list[CapabilityAsset],
    list[CapabilityCoverage],
    list[CapabilitySignal],
    list[CapabilityRelation],
]:
    source = _text(
        payload.get("source")
        or observation.target
        or observation.source_capability
        or "container_config",
        1024,
    )
    stages = payload.get("stages")
    services = payload.get("services")
    stage_rows = stages if isinstance(stages, list) else []
    service_rows = services if isinstance(services, list) else []
    signal_names = sorted(
        {
            _text(value, 120)
            for row in (*stage_rows, *service_rows)
            if isinstance(row, Mapping)
            for value in (
                row.get("signals")
                if isinstance(row.get("signals"), list)
                else ()
            )
            if _text(value, 120)
        }
    )[:64]
    stage_count = _integer_or_none(payload.get("stage_count"))
    service_count = _integer_or_none(payload.get("service_count"))
    details = {
        "result_kind": kind,
        "format": _text(payload.get("format"), 64),
        "stage_count": stage_count if stage_count is not None else len(stage_rows),
        "service_count": (
            service_count if service_count is not None else len(service_rows)
        ),
        "signal_count": len(signal_names),
        "signals": signal_names,
        "truncated": bool(payload.get("truncated")),
    }
    assets = [
        _asset(
            "source_file",
            source,
            attributes={
                "format": details["format"],
                "stage_count": details["stage_count"],
                "service_count": details["service_count"],
                "signal_count": details["signal_count"],
                "truncated": details["truncated"],
            },
        )
    ]
    coverage = [
        _coverage(
            "container",
            source,
            "observed",
            summary=observation.summary,
            details=details,
        )
    ]
    signals = [
        _signal(
            "container_security_signals",
            summary=observation.summary,
            details=details,
        )
    ]
    return assets, coverage, signals, []


def _normalize_workspace_result(
    kind: str,
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[
    list[CapabilityAsset],
    list[CapabilityCoverage],
    list[CapabilitySignal],
    list[CapabilityRelation],
]:
    if kind in _PROCESS_KINDS:
        return _normalize_process(kind, payload, observation)
    if kind == "source_file":
        return _normalize_source_file(payload, observation)
    if kind in {"workspace_file", "workspace_patch"}:
        return _normalize_workspace_change(kind, payload, observation)
    if kind.startswith("workspace.git."):
        return _normalize_workspace_git(kind, payload, observation)
    if kind in _CONTAINER_KINDS:
        return _normalize_container(kind, payload, observation)
    return [], [], [], []


__all__ = ["_normalize_workspace_result", "is_workspace_result_kind"]
