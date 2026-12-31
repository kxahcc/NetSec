"""Challenge-level benchmark suites over the shared competition runtime."""

from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator
from urllib.parse import urlsplit

from agent.runtime import default_runtime_v3_harness_registry
from netsec_runtime_v3_contracts import ContinuityMode, TargetContext

from .benchmark_catalog import (
    BenchmarkCatalogItem,
    BenchmarkCatalogSnapshot,
    BenchmarkCatalogSpec,
    HttpRetryPolicy,
    fetch_benchmark_catalog,
    lookup_json_path,
    request_with_retries,
)
from .benchmark_planner import (
    BENCHMARK_ROLE_PLAN_SCHEMA_VERSION,
    BenchmarkRolePlan,
    BenchmarkRolePlanner,
    BenchmarkRolePlannerSpec,
    BenchmarkRoutingCandidate,
    BenchmarkRoutingOption,
    build_model_benchmark_role_planner,
)
from .challenge_session import ChallengeSessionManager
from .competition import (
    CompetitionExecutionSpec,
    CompetitionLimits,
    CompetitionTaskSpec,
    LoadedCompetitionTask,
    load_competition_task,
)
from .competition_budget import CompetitionBudgetPolicy
from .provider_recovery import ProviderRecoveryPolicy
from .competition_campaign import (
    COMPETITION_CAMPAIGN_SCHEMA_VERSION,
    CompetitionCampaignHarness,
    CompetitionCampaignLimits,
    CompetitionCampaignTaskResult,
    LoadedCompetitionCampaign,
    load_competition_campaign,
)
from .competition_scheduler import CampaignSchedulerSpec
from .headless import load_challenge
from .headless_config import HeadlessChallenge


BENCHMARK_SUITE_SCHEMA_VERSION = "netsec.runtime_v3_benchmark_suite/1"
BENCHMARK_SUITE_RESULT_SCHEMA_VERSION = (
    "netsec.runtime_v3_benchmark_suite_result/1"
)
_SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_PROMPT_FIELD = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
_ENTRY_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class BenchmarkRoleRoute(_Frozen):
    id: str = Field(default="", max_length=64)
    description: str = Field(default="", max_length=500)
    match_field: str = Field(default="id", min_length=1, max_length=80)
    pattern: str = Field(min_length=1, max_length=500)
    preset_id: str = Field(min_length=1, max_length=160)
    role: str = Field(min_length=1, max_length=160)
    task_type: str = Field(min_length=1, max_length=80)
    capability_packs: tuple[str, ...] = Field(default_factory=tuple)

    @model_validator(mode="after")
    def validate_route(self) -> BenchmarkRoleRoute:
        try:
            re.compile(self.pattern)
        except re.error as exc:
            raise ValueError(f"invalid benchmark role route regex: {exc}") from exc
        if any(not item.strip() or len(item) > 160 for item in self.capability_packs):
            raise ValueError("benchmark role route capability packs must be non-empty")
        return self


class BenchmarkRoleRouting(_Frozen):
    default_preset_id: str = Field(default="", max_length=160)
    default_role: str = Field(default="", max_length=160)
    default_task_type: str = Field(default="", max_length=80)
    default_capability_packs: tuple[str, ...] = Field(default_factory=tuple)
    routes: tuple[BenchmarkRoleRoute, ...] = Field(default_factory=tuple)
    planner: BenchmarkRolePlannerSpec | None = None

    @model_validator(mode="after")
    def normalize_routes(self) -> BenchmarkRoleRouting:
        used: set[str] = set()
        normalized: list[BenchmarkRoleRoute] = []
        for index, route in enumerate(self.routes):
            route_id = route.id or f"route-{index + 1}"
            if not _SAFE_ID.fullmatch(route_id):
                raise ValueError(f"unsafe benchmark role route id: {route_id!r}")
            if route_id in used:
                raise ValueError(f"duplicate benchmark role route id: {route_id}")
            used.add(route_id)
            normalized.append(
                route if route.id else route.model_copy(update={"id": route_id})
            )
        return self.model_copy(update={"routes": tuple(normalized)})


class BenchmarkCampaignSettings(_Frozen):
    max_parallel: int = Field(default=3, ge=1, le=32)
    wall_time_seconds: int | None = Field(default=None, ge=1, le=7 * 86400)
    time_slice_seconds: float = Field(
        default=1800.0,
        ge=0.05,
        le=86400.0,
        allow_inf_nan=False,
    )
    pending_retry_seconds: float = Field(
        default=30.0,
        ge=0.0,
        le=86400.0,
        allow_inf_nan=False,
    )
    limits: CompetitionCampaignLimits = Field(
        default_factory=CompetitionCampaignLimits
    )
    default_task_limits: CompetitionLimits | None = None
    budget_policy: CompetitionBudgetPolicy | None = None
    scheduler: CampaignSchedulerSpec | None = None
    provider_recovery: ProviderRecoveryPolicy = Field(
        default_factory=ProviderRecoveryPolicy
    )


class BenchmarkTargetCloseSpec(_Frozen):
    url: str = Field(min_length=1, max_length=4000)
    method: Literal["POST", "PUT", "DELETE"] = "POST"
    headers: dict[str, str] = Field(default_factory=dict)
    query: dict[str, str] = Field(default_factory=dict)
    body: dict[str, Any] = Field(default_factory=dict)
    retry: HttpRetryPolicy = Field(default_factory=HttpRetryPolicy)
    accepted_http_statuses: tuple[int, ...] = (200,)

    @model_validator(mode="after")
    def validate_headers(self) -> BenchmarkTargetCloseSpec:
        if any("\n" in key or "\r" in key for key in self.headers):
            raise ValueError("benchmark close header names must be single-line")
        if any("\n" in value or "\r" in value for value in self.headers.values()):
            raise ValueError("benchmark close header values must be single-line")
        return self


class BenchmarkPreflightSpec(_Frozen):
    """A bounded platform-owned readiness check before any benchmark work."""

    id: str = Field(default="preflight", min_length=1, max_length=64)
    url: str = Field(min_length=1, max_length=4000)
    method: Literal["GET", "POST"] = "GET"
    headers: dict[str, str] = Field(default_factory=dict)
    query: dict[str, str] = Field(default_factory=dict)
    json_body: dict[str, Any] = Field(default_factory=dict)
    expected_status: int = Field(default=200, ge=100, le=599)
    response_json_path: str = Field(default="", max_length=500)
    expected_json_value: str | int | float | bool | None = None
    retry: HttpRetryPolicy = Field(default_factory=HttpRetryPolicy)

    @model_validator(mode="after")
    def validate_preflight(self) -> BenchmarkPreflightSpec:
        if not _SAFE_ID.fullmatch(self.id):
            raise ValueError("benchmark preflight id contains unsafe characters")
        parsed = urlsplit(self.url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("benchmark preflight requires an absolute HTTP URL")
        if parsed.username or parsed.password:
            raise ValueError("benchmark preflight URL must not contain credentials")
        if any(character in self.url for character in "\r\n"):
            raise ValueError("benchmark preflight URL must be single-line")
        for key, value in self.headers.items():
            if (
                not str(key).strip()
                or "\n" in key
                or "\r" in key
                or "\n" in value
                or "\r" in value
            ):
                raise ValueError("benchmark preflight headers must be single-line")
        if self.response_json_path and self.expected_json_value is None:
            raise ValueError(
                "benchmark preflight expected_json_value is required when "
                "response_json_path is set"
            )
        if self.json_body and self.method != "POST":
            raise ValueError("benchmark preflight json_body requires POST")
        return self


class BenchmarkSuiteSpec(_Frozen):
    schema_version: Literal[
        "netsec.runtime_v3_benchmark_suite/1"
    ] = BENCHMARK_SUITE_SCHEMA_VERSION
    suite_id: str = Field(min_length=1, max_length=64)
    catalog: BenchmarkCatalogSpec
    reconcile_catalog: BenchmarkCatalogSpec | None = None
    task_template: str = Field(min_length=1, max_length=4000)
    session_title_template: str = Field(default="{{title}}", max_length=4000)
    prompt_template: str = Field(min_length=1, max_length=30000)
    role_routing: BenchmarkRoleRouting = Field(default_factory=BenchmarkRoleRouting)
    preflight: tuple[BenchmarkPreflightSpec, ...] = Field(default_factory=tuple)
    campaign: BenchmarkCampaignSettings = Field(
        default_factory=BenchmarkCampaignSettings
    )
    close_targets: BenchmarkTargetCloseSpec | None = None
    reconcile_after_run: bool = True

    @model_validator(mode="after")
    def validate_suite(self) -> BenchmarkSuiteSpec:
        if not _SAFE_ID.fullmatch(self.suite_id):
            raise ValueError("benchmark suite_id contains unsafe characters")
        template = Path(self.task_template)
        if template.is_absolute() or ".." in template.parts:
            raise ValueError(
                "benchmark task_template must stay under the suite directory"
            )
        if not self.session_title_template.strip():
            raise ValueError("benchmark session_title_template must be non-empty")
        if self.role_routing.planner is not None:
            if not self.role_routing.routes:
                raise ValueError("model role planner requires declared routes")
            if any(
                not route.description.strip()
                for route in self.role_routing.routes
            ):
                raise ValueError(
                    "model role planner requires a description for every route"
                )
        return self


class BenchmarkChallengeOutcome(_Frozen):
    entry_id: str
    challenge_id: str
    title: str
    preset_id: str = ""
    role: str = ""
    task_type: str = ""
    route_id: str = "default"
    route_source: Literal["model", "rule", "default"] = "default"
    route_reason: str = ""
    capability_packs: tuple[str, ...] = ()
    session_id: str = ""
    run_id: str = ""
    runtime_status: str = ""
    runtime_accepted: bool = False
    runtime_exit_code: int = 20
    answer: str = ""
    confirmed_results: tuple[str, ...] = ()
    evaluator_disposition: str = ""
    evaluator_completion: str = ""
    error: str = ""
    official_fields: dict[str, str | int | float | bool | None] = Field(
        default_factory=dict
    )
    official_completed: bool | None = None
    official_score: float | None = None
    official_max_score: float | None = None
    cleanup: dict[str, Any] = Field(default_factory=dict)


class BenchmarkSuiteResult(_Frozen):
    schema_version: Literal[
        "netsec.runtime_v3_benchmark_suite_result/1"
    ] = BENCHMARK_SUITE_RESULT_SCHEMA_VERSION
    suite_id: str
    status: Literal["completed", "completed_with_failures", "deadline_exceeded"]
    exit_code: int
    challenge_count: int
    runtime_succeeded_count: int
    runtime_failed_count: int
    official_completed_count: int | None = None
    official_completed_max_score_total: float | None = None
    official_score_total: float | None = None
    reconciliation_status: Literal["ok", "failed", "skipped"] = "skipped"
    reconciliation_error: str = ""
    role_plan_path: str = ""
    role_planning_policy: Literal["deterministic", "model_assisted"] = (
        "deterministic"
    )
    role_planner_model_assignments: int = 0
    role_planner_fallbacks: int = 0
    role_planner_usage: dict[str, Any] = Field(default_factory=dict)
    preflight_results: tuple[dict[str, Any], ...] = ()
    catalog_snapshot_path: str = ""
    inputs_root: str = ""
    campaign_result_path: str = ""
    result_path: str = ""
    results: tuple[BenchmarkChallengeOutcome, ...] = ()


@dataclass(frozen=True)
class LoadedBenchmarkSuite:
    spec: BenchmarkSuiteSpec
    manifest_path: Path
    task_template_path: Path
    task_template: LoadedCompetitionTask
    base_challenge_payload: dict[str, Any]
    secret_values: dict[str, str]


@dataclass(frozen=True)
class BenchmarkRouteDecision:
    preset_id: str
    role: str
    task_type: str
    capability_packs: tuple[str, ...]
    route_id: str = "default"
    source: Literal["model", "rule", "default"] = "default"
    reason: str = ""


@dataclass(frozen=True)
class BenchmarkPlannedChallenge:
    entry_id: str
    item: BenchmarkCatalogItem
    title: str
    decision: BenchmarkRouteDecision
    prompt: str
    task_path: Path
    challenge_path: Path


@dataclass(frozen=True)
class BenchmarkSuitePlan:
    suite: LoadedBenchmarkSuite
    challenges: tuple[BenchmarkPlannedChallenge, ...]
    inputs_root: Path
    catalog_snapshot_path: Path
    campaign_path: Path
    campaign: LoadedCompetitionCampaign
    role_plan: BenchmarkRolePlan
    role_plan_path: Path
    role_planner_model_assignments: int = 0
    role_planner_fallbacks: int = 0
    preflight_results: tuple[dict[str, Any], ...] = ()


def _safe_relative_file(base: Path, value: str, *, label: str) -> Path:
    root = base.expanduser().resolve()
    path = (root / value).expanduser().resolve()
    if not path.is_relative_to(root) or not path.is_file():
        raise ValueError(f"{label} is not an authorized suite-local file: {value}")
    return path


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file():
        try:
            if path.read_text(encoding="utf-8") == text:
                return
        except OSError:
            pass
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(text, encoding="utf-8", newline="\n")
    os.replace(temporary, path)


def _copy_file(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    payload = source.read_bytes()
    if destination.is_file() and destination.read_bytes() == payload:
        return
    temporary = destination.with_name(f".{destination.name}.{os.getpid()}.tmp")
    temporary.write_bytes(payload)
    os.replace(temporary, destination)


def _route_surface(
    registry: Any,
    *,
    preset_id: str,
    role: str,
    task_type: str,
    adapter_id: str,
) -> Any | None:
    resolution = registry.resolve_effective_profile(
        preset_id=preset_id,
        role=role,
        task_type=task_type,
        target_context=TargetContext.COMPETITION,
        continuity_mode=ContinuityMode.SINGLE_RUN,
        adapter_id=adapter_id,
    )
    return resolution.role_surface


def _validate_routes(suite: LoadedBenchmarkSuite) -> None:
    registry = default_runtime_v3_harness_registry()
    routing = suite.spec.role_routing
    base_task = suite.base_challenge_payload.get("task", {})
    adapter_id = str(base_task.get("adapter_id") or "")
    if not adapter_id:
        raise ValueError("benchmark task template requires a non-empty adapter_id")
    base_task_type = str(base_task.get("task_type") or "general")
    base_preset = suite.task_template.spec.execution.preset_id
    base_role = suite.task_template.spec.execution.role
    variants = [
        (
            routing.default_preset_id or base_preset,
            routing.default_role or base_role,
            routing.default_task_type or base_task_type,
        ),
        *(
            (route.preset_id, route.role, route.task_type)
            for route in routing.routes
        ),
    ]
    for preset_id, role, task_type in variants:
        _route_surface(
            registry,
            preset_id=preset_id,
            role=role,
            task_type=task_type,
            adapter_id=adapter_id,
        )
    from agent.tools.domain_packs import build_domain_pack_registry

    pack_registry = build_domain_pack_registry(
        workspace=suite.manifest_path.parent,
    )
    installed_packs = set(pack_registry.installed_pack_ids)
    declared_packs = [
        *(
            str(item)
            for item in (base_task.get("capability_packs") or ())
        ),
        *routing.default_capability_packs,
        *(
            pack
            for route in routing.routes
            for pack in route.capability_packs
        ),
    ]
    unknown_packs = sorted(
        {item for item in declared_packs if item and item not in installed_packs}
    )
    if unknown_packs:
        raise ValueError(
            "benchmark suite declares unknown capability packs: "
            + ", ".join(unknown_packs)
        )
    allowed_match_fields = {
        "id",
        "title",
        "description",
        *suite.spec.catalog.fields,
    }
    for route in routing.routes:
        if route.match_field not in allowed_match_fields:
            raise ValueError(
                f"benchmark role route matches unknown field {route.match_field!r}"
            )


def load_benchmark_suite(path: str | Path) -> LoadedBenchmarkSuite:
    manifest_path = Path(path).expanduser().resolve()
    payload = yaml.safe_load(manifest_path.read_text(encoding="utf-8")) or {}
    spec = BenchmarkSuiteSpec.model_validate(payload)
    task_template_path = _safe_relative_file(
        manifest_path.parent,
        spec.task_template,
        label="benchmark task_template",
    )
    task_template = load_competition_task(task_template_path)
    loaded_challenge = load_challenge(task_template.challenge_path)
    base_challenge_payload = loaded_challenge.config.model_dump(mode="json")
    loaded = LoadedBenchmarkSuite(
        spec=spec,
        manifest_path=manifest_path,
        task_template_path=task_template_path,
        task_template=task_template,
        base_challenge_payload=copy.deepcopy(dict(base_challenge_payload)),
        secret_values=dict(loaded_challenge.secret_values),
    )
    _validate_routes(loaded)
    return loaded


def _match_value(item: BenchmarkCatalogItem, field: str) -> str:
    if field == "id":
        return item.challenge_id
    if field == "title":
        return item.title
    if field == "description":
        return item.description
    return str(item.fields.get(field) or "")


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float, str)):
        return str(value)
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _template_values(
    *,
    item: BenchmarkCatalogItem,
    entry_id: str = "",
    decision: BenchmarkRouteDecision | None = None,
) -> dict[str, str]:
    values = {
        "challenge_id": item.challenge_id,
        "title": item.title,
        "description": item.description,
        "entry_id": entry_id,
        **{key: _text(value) for key, value in item.fields.items()},
    }
    if decision is not None:
        values.update(
            {
                "preset_id": decision.preset_id,
                "role": decision.role,
                "task_type": decision.task_type,
            }
        )
    return values


def _render_template(template: str, values: Mapping[str, str], *, label: str) -> str:
    def replace(match: re.Match[str]) -> str:
        key = match.group(1)
        if key not in values:
            raise ValueError(f"unknown {label} placeholder: {key}")
        return values[key]

    return _PROMPT_FIELD.sub(replace, template)


def _safe_entry_id(challenge_id: str, used: set[str]) -> str:
    base = re.sub(r"[^A-Za-z0-9_.-]+", "-", challenge_id).strip(".-_")
    if not base:
        base = "challenge"
    if not base[0].isalnum():
        base = "c-" + base
    candidate = base[:64]
    if candidate in used:
        suffix = hashlib.sha256(challenge_id.encode("utf-8")).hexdigest()[:8]
        candidate = f"{base[:55]}-{suffix}"
    counter = 2
    while candidate in used:
        suffix = hashlib.sha256(
            f"{challenge_id}:{counter}".encode("utf-8")
        ).hexdigest()[:8]
        candidate = f"{base[:55]}-{suffix}"
        counter += 1
    if not _ENTRY_ID.fullmatch(candidate):
        raise ValueError("failed to derive a safe benchmark entry id")
    used.add(candidate)
    return candidate


def _decision_for_route(
    suite: LoadedBenchmarkSuite,
    item: BenchmarkCatalogItem,
    route: BenchmarkRoleRoute | None,
    *,
    source: Literal["model", "rule", "default"],
    reason: str = "",
) -> BenchmarkRouteDecision:
    routing = suite.spec.role_routing
    base_task = suite.base_challenge_payload.get("task", {})
    if route is not None:
        preset_id = route.preset_id
        role = route.role
        task_type = route.task_type
        capability_packs = route.capability_packs
        route_id = route.id
    else:
        preset_id = (
            routing.default_preset_id
            or suite.task_template.spec.execution.preset_id
        )
        role = routing.default_role or suite.task_template.spec.execution.role
        task_type = routing.default_task_type or str(
            base_task.get("task_type") or "general"
        )
        capability_packs = routing.default_capability_packs
        route_id = "default"
    registry = default_runtime_v3_harness_registry()
    adapter_id = str(
        suite.base_challenge_payload.get("task", {}).get("adapter_id") or ""
    )
    surface = _route_surface(
        registry,
        preset_id=preset_id,
        role=role,
        task_type=task_type,
        adapter_id=adapter_id,
    )
    base_packs = tuple(
        str(pack)
        for pack in (
            suite.base_challenge_payload.get("task", {}).get("capability_packs")
            or ()
        )
    )
    domain_packs = (
        (surface.pack_id, *surface.supporting_pack_ids)
        if surface is not None
        else ()
    )
    return BenchmarkRouteDecision(
        preset_id=preset_id,
        role=role,
        task_type=task_type,
        capability_packs=tuple(
            dict.fromkeys((*base_packs, *capability_packs, *domain_packs))
        ),
        route_id=route_id,
        source=source,
        reason=reason[:500],
    )


def _deterministic_decision(
    suite: LoadedBenchmarkSuite,
    item: BenchmarkCatalogItem,
) -> BenchmarkRouteDecision:
    for route in suite.spec.role_routing.routes:
        if re.search(route.pattern, _match_value(item, route.match_field)):
            return _decision_for_route(
                suite,
                item,
                route,
                source="rule",
                reason=f"matched {route.match_field} pattern",
            )
    return _decision_for_route(
        suite,
        item,
        None,
        source="default",
        reason="no declared route matched; base template applied",
    )


def _routing_options(suite: LoadedBenchmarkSuite) -> tuple[BenchmarkRoutingOption, ...]:
    registry = default_runtime_v3_harness_registry()
    adapter_id = str(
        suite.base_challenge_payload.get("task", {}).get("adapter_id") or ""
    )
    options: list[BenchmarkRoutingOption] = []
    for route in suite.spec.role_routing.routes:
        surface = _route_surface(
            registry,
            preset_id=route.preset_id,
            role=route.role,
            task_type=route.task_type,
            adapter_id=adapter_id,
        )
        domains = (
            tuple(surface.profile.domains)
            if surface is not None
            else ("general", "orchestration")
        )
        options.append(
            BenchmarkRoutingOption(
                route_id=route.id,
                description=route.description,
                preset_id=route.preset_id,
                role=route.role,
                task_type=route.task_type,
                domains=domains,
            )
        )
    return tuple(options)


def _debit_aggregate_limits(
    limits: CompetitionCampaignLimits,
    usage: Mapping[str, Any],
) -> CompetitionCampaignLimits:
    updates: dict[str, int | float] = {}
    model_calls = int(usage.get("model_calls") or 0)
    for field, usage_key, is_float in (
        ("max_cost_usd", "estimated_cost_usd", True),
        ("max_total_tokens", "total_tokens", False),
        ("max_uncached_tokens", "uncached_tokens", False),
    ):
        cap = getattr(limits, field)
        if cap is None:
            continue
        raw_spend = usage.get(usage_key)
        if raw_spend is None:
            if model_calls > 0:
                raise ValueError(
                    f"role planner {usage_key} telemetry is unavailable under "
                    "a capped campaign budget"
                )
            spend = 0.0
        else:
            if isinstance(raw_spend, bool):
                raise ValueError(f"role planner {usage_key} must be numeric")
            try:
                spend = float(raw_spend)
            except (TypeError, ValueError, OverflowError) as exc:
                raise ValueError(f"role planner {usage_key} must be numeric") from exc
            if not math.isfinite(spend) or spend < 0:
                raise ValueError(f"role planner {usage_key} must be finite and non-negative")
        if spend > float(cap) + (1e-9 if is_float else 0):
            raise ValueError(
                f"role planner exceeded aggregate budget for {field}: "
                f"{spend:g} > {float(cap):g}"
            )
        remaining = float(cap) - spend
        updates[field] = round(remaining, 6) if is_float else int(remaining)
    return limits.model_copy(update=updates)


def _write_generated_task(
    *,
    suite: LoadedBenchmarkSuite,
    item: BenchmarkCatalogItem,
    entry_id: str,
    title: str,
    decision: BenchmarkRouteDecision,
    prompt: str,
    entry_dir: Path,
) -> tuple[Path, Path]:
    challenge_payload = copy.deepcopy(suite.base_challenge_payload)
    task_payload = challenge_payload.setdefault("task", {})
    if not isinstance(task_payload, dict):
        raise ValueError("benchmark challenge template task must be an object")
    task_payload["task_type"] = decision.task_type
    task_payload["objective"] = prompt
    task_payload["capability_packs"] = list(decision.capability_packs)
    metadata = dict(task_payload.get("metadata") or {})
    metadata.update(
        {
            "title": title[:200],
            "benchmark_suite_id": suite.spec.suite_id,
            "benchmark_challenge_id": item.challenge_id,
            "benchmark_entry_id": entry_id,
            "benchmark_role": decision.role,
            "benchmark_preset_id": decision.preset_id,
            "benchmark_task_type": decision.task_type,
            "benchmark_catalog_fields": {
                key: value for key, value in item.fields.items()
            },
        }
    )
    task_payload["metadata"] = metadata
    challenge_payload["run_id"] = f"{suite.spec.suite_id}-{entry_id}"[:200]
    publication = challenge_payload.get("publication")
    if isinstance(publication, dict) and publication.get("enabled"):
        publication["work_session_title"] = title
    secret_env = str(challenge_payload.get("secret_env") or "")
    if secret_env and not Path(secret_env).is_absolute():
        challenge_payload["secret_env"] = str(
            (suite.task_template.challenge_path.parent / secret_env).resolve()
        )
    validated_challenge = HeadlessChallenge.model_validate(challenge_payload)
    challenge_path = entry_dir / "challenge.yaml"
    _atomic_write(
        challenge_path,
        yaml.safe_dump(
            validated_challenge.model_dump(mode="json"),
            sort_keys=True,
            allow_unicode=True,
        ),
    )
    execution = CompetitionExecutionSpec(
        preset_id=decision.preset_id,
        role=decision.role,
    )
    task_updates = {
        "challenge_id": item.challenge_id,
        "prompt": prompt,
        "challenge_file": "challenge.yaml",
        "attachments": tuple(
            relative for relative, _ in suite.task_template.attachment_paths
        ),
        "execution": execution,
    }
    generated_task = CompetitionTaskSpec.model_validate(
        {
            **suite.task_template.spec.model_dump(mode="json"),
            **task_updates,
            "execution": execution.model_dump(mode="json"),
        }
    )
    task_path = entry_dir / "task.yaml"
    _atomic_write(
        task_path,
        yaml.safe_dump(
            generated_task.model_dump(mode="json"),
            sort_keys=True,
            allow_unicode=True,
        ),
    )
    return task_path, challenge_path


def _read_snapshot(path: Path) -> tuple[BenchmarkCatalogItem, ...]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    snapshot = BenchmarkCatalogSnapshot.model_validate(payload)
    if not snapshot.items:
        raise ValueError("benchmark catalog snapshot contains no challenges")
    return snapshot.items


def _write_snapshot(path: Path, items: Sequence[BenchmarkCatalogItem]) -> None:
    snapshot = BenchmarkCatalogSnapshot(items=tuple(items))
    _atomic_write(path, snapshot.model_dump_json(indent=2) + "\n")


def _role_plan_document(
    *,
    suite_id: str,
    policy: Literal["deterministic", "model_assisted"],
    source: Literal["deterministic", "model", "fallback"],
    decisions: Mapping[str, BenchmarkRouteDecision],
    rejected: Sequence[str],
    warnings: Sequence[str],
    reason: str,
    usage: Mapping[str, Any],
) -> dict[str, Any]:
    return {
        "schema_version": BENCHMARK_ROLE_PLAN_SCHEMA_VERSION,
        "suite_id": suite_id,
        "policy": policy,
        "source": source,
        "assignments": {
            entry_id: {
                "route_id": decision.route_id,
                "source": decision.source,
                "preset_id": decision.preset_id,
                "role": decision.role,
                "task_type": decision.task_type,
                "capability_packs": list(decision.capability_packs),
                "reason": decision.reason[:300],
            }
            for entry_id, decision in decisions.items()
        },
        "rejected_assignments": list(dict.fromkeys(str(item) for item in rejected)),
        "warnings": list(dict.fromkeys(str(item)[:500] for item in warnings)),
        "reason": reason[:1000],
        "usage": dict(usage),
    }


def _restore_route_decision(
    suite: LoadedBenchmarkSuite,
    record: Any,
    fallback: BenchmarkRouteDecision,
) -> BenchmarkRouteDecision:
    if not isinstance(record, Mapping):
        return fallback
    source = str(record.get("source") or "")
    if source not in {"model", "rule", "default"}:
        return fallback
    preset_id = str(record.get("preset_id") or "").strip()
    role = str(record.get("role") or "").strip()
    task_type = str(record.get("task_type") or "").strip()
    route_id = str(record.get("route_id") or "default").strip() or "default"
    if not preset_id or not role or not task_type:
        return fallback
    adapter_id = str(
        suite.base_challenge_payload.get("task", {}).get("adapter_id") or ""
    )
    try:
        _route_surface(
            default_runtime_v3_harness_registry(),
            preset_id=preset_id,
            role=role,
            task_type=task_type,
            adapter_id=adapter_id,
        )
    except Exception:  # noqa: BLE001 - corrupted saved routing cannot widen authority
        return fallback
    raw_packs = record.get("capability_packs")
    packs = (
        tuple(str(item) for item in raw_packs)
        if isinstance(raw_packs, list) and raw_packs
        else fallback.capability_packs
    )
    return BenchmarkRouteDecision(
        preset_id=preset_id,
        role=role,
        task_type=task_type,
        capability_packs=packs,
        route_id=route_id,
        source=source,  # type: ignore[arg-type]
        reason=str(record.get("reason") or "")[:500],
    )


def _preflight_value_matches(actual: Any, expected: Any) -> bool:
    if isinstance(expected, bool):
        return actual is expected
    if (
        isinstance(expected, (int, float))
        and not isinstance(expected, bool)
        and isinstance(actual, (int, float))
        and not isinstance(actual, bool)
    ):
        return float(actual) == float(expected)
    return str(actual) == str(expected)


def run_benchmark_preflight(
    suite: LoadedBenchmarkSuite,
    inputs_root: Path,
    *,
    transport: Any | None = None,
) -> tuple[dict[str, Any], ...]:
    results: list[dict[str, Any]] = []
    for check in suite.spec.preflight:
        try:
            response, attempts = request_with_retries(
                check.method,
                check.url,
                headers=check.headers,
                query=check.query,
                json_body=check.json_body or None,
                retry=check.retry,
                transport=transport,
                environment=suite.secret_values,
            )
            if int(response.status) != int(check.expected_status):
                raise ValueError(
                    f"benchmark preflight {check.id!r} returned HTTP "
                    f"{int(response.status)} (expected {check.expected_status})"
                )
            if check.response_json_path:
                try:
                    decoded = json.loads(response.body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise ValueError(
                        f"benchmark preflight {check.id!r} did not return JSON"
                    ) from exc
                actual = lookup_json_path(decoded, check.response_json_path)
                if not _preflight_value_matches(
                    actual,
                    check.expected_json_value,
                ):
                    raise ValueError(
                        f"benchmark preflight {check.id!r} response field "
                        f"{check.response_json_path!r} did not match"
                    )
            results.append(
                {
                    "id": check.id,
                    "status": "passed",
                    "http_status": int(response.status),
                    "attempts": attempts,
                }
            )
        except Exception as exc:  # noqa: BLE001 - no Session may start
            failure = {
                "schema_version": (
                    "netsec.runtime_v3_benchmark_preflight_result/1"
                ),
                "suite_id": suite.spec.suite_id,
                "results": [
                    *results,
                    {
                        "id": check.id,
                        "status": "failed",
                        "error": str(exc)[:1000],
                    },
                ],
            }
            _atomic_write(
                inputs_root / "preflight-result.json",
                json.dumps(failure, ensure_ascii=False, indent=2, sort_keys=True)
                + "\n",
            )
            raise
    if results:
        _atomic_write(
            inputs_root / "preflight-result.json",
            json.dumps(
                {
                    "schema_version": (
                        "netsec.runtime_v3_benchmark_preflight_result/1"
                    ),
                    "suite_id": suite.spec.suite_id,
                    "results": results,
                },
                ensure_ascii=False,
                indent=2,
                sort_keys=True,
            )
            + "\n",
        )
    return tuple(results)


def _plan_benchmark_suite(
    suite: LoadedBenchmarkSuite,
    sessions_root: Path,
    *,
    resume: bool,
    transport: Any | None = None,
    role_planner: BenchmarkRolePlanner | None = None,
) -> BenchmarkSuitePlan:
    inputs_root = sessions_root / ".benchmark-inputs" / suite.spec.suite_id
    preflight_results = run_benchmark_preflight(
        suite,
        inputs_root,
        transport=transport,
    )
    snapshot_path = inputs_root / "catalog-snapshot.json"
    if resume and snapshot_path.is_file():
        items = _read_snapshot(snapshot_path)
    else:
        items = fetch_benchmark_catalog(
            suite.spec.catalog,
            suite.manifest_path.parent,
            transport=transport,
            environment=suite.secret_values,
        )
        _write_snapshot(snapshot_path, items)
    if len(items) > 256:
        raise ValueError("benchmark suite may contain at most 256 challenges")
    used_entry_ids: set[str] = set()
    entry_items: list[tuple[BenchmarkCatalogItem, str]] = []
    for item in items:
        entry_items.append(
            (item, _safe_entry_id(item.challenge_id, used_entry_ids))
        )
    deterministic = {
        entry_id: _deterministic_decision(suite, item)
        for item, entry_id in entry_items
    }
    role_plan_path = inputs_root / "role-plan.json"
    routing = suite.spec.role_routing
    decisions = dict(deterministic)
    policy: Literal["deterministic", "model_assisted"] = (
        "model_assisted" if routing.planner is not None else "deterministic"
    )
    source: Literal["deterministic", "model", "fallback"] = "deterministic"
    model_assignments = 0
    fallbacks = 0
    rejected: list[str] = []
    warnings: list[str] = []
    reason = ""
    usage: dict[str, Any] = {}
    campaign_limits = suite.spec.campaign.limits
    resumed_role_plan = False
    if resume and role_plan_path.is_file():
        try:
            saved_doc = json.loads(role_plan_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            saved_doc = None
        if (
            isinstance(saved_doc, Mapping)
            and saved_doc.get("suite_id") == suite.spec.suite_id
        ):
            resumed_role_plan = True
            policy = (
                "model_assisted"
                if saved_doc.get("policy") == "model_assisted"
                else "deterministic"
            )
            saved_assignments = saved_doc.get("assignments")
            decisions = {}
            for item, entry_id in entry_items:
                record = (
                    saved_assignments.get(entry_id)
                    if isinstance(saved_assignments, Mapping)
                    else None
                )
                restored = _restore_route_decision(
                    suite,
                    record,
                    deterministic[entry_id],
                )
                decisions[entry_id] = restored
                if restored.source == "model":
                    model_assignments += 1
                elif policy == "model_assisted":
                    fallbacks += 1
            saved_source = str(saved_doc.get("source") or "")
            source = (
                saved_source
                if saved_source in {"deterministic", "model", "fallback"}
                else ("deterministic" if policy == "deterministic" else "fallback")
            )
            raw_usage = saved_doc.get("usage")
            usage = dict(raw_usage) if isinstance(raw_usage, Mapping) else {}
            raw_rejected = saved_doc.get("rejected_assignments")
            rejected = (
                [str(item) for item in raw_rejected]
                if isinstance(raw_rejected, list)
                else []
            )
            raw_warnings = saved_doc.get("warnings")
            warnings = (
                [str(item) for item in raw_warnings]
                if isinstance(raw_warnings, list)
                else []
            )
            reason = str(saved_doc.get("reason") or "")
            if policy == "model_assisted":
                campaign_limits = _debit_aggregate_limits(
                    suite.spec.campaign.limits,
                    usage,
                )
    if not resumed_role_plan and routing.planner is not None:
        planner = role_planner or build_model_benchmark_role_planner(
            spec=routing.planner,
            config=suite.base_challenge_payload.get("provider") or {},
            secrets=suite.secret_values,
            suite_id=suite.spec.suite_id,
            aggregate_limits=suite.spec.campaign.limits.model_dump(mode="json"),
        )
        options = _routing_options(suite)
        candidates = tuple(
            BenchmarkRoutingCandidate(
                entry_id=entry_id,
                challenge_id=item.challenge_id,
                title=item.title,
                description=item.description,
                fields=dict(item.fields),
            )
            for item, entry_id in entry_items
        )
        raw_plan = planner.plan(
            suite_id=suite.spec.suite_id,
            candidates=candidates,
            options=options,
        )
        route_by_id = {route.id: route for route in routing.routes}
        suite_matches = not raw_plan.suite_id or (
            raw_plan.suite_id == suite.spec.suite_id
        )
        decisions = {}
        model_assignments = 0
        fallbacks = 0
        local_rejected: list[str] = []
        known_entries = {entry_id for _, entry_id in entry_items}
        for item, entry_id in entry_items:
            raw_route_id = (
                raw_plan.assignments.get(entry_id) if suite_matches else None
            )
            route = route_by_id.get(raw_route_id) if raw_route_id else None
            if route is not None:
                decisions[entry_id] = _decision_for_route(
                    suite,
                    item,
                    route,
                    source="model",
                    reason=raw_plan.assignment_reasons.get(
                        entry_id,
                        raw_plan.reason,
                    ),
                )
                model_assignments += 1
            else:
                decisions[entry_id] = deterministic[entry_id]
                fallbacks += 1
                if raw_route_id:
                    local_rejected.append(f"{entry_id}:{raw_route_id}")
        for entry_id, route_id in raw_plan.assignments.items():
            if entry_id not in known_entries:
                local_rejected.append(f"{entry_id}:{route_id}")
        rejected = [*raw_plan.rejected_assignments, *local_rejected]
        warnings = list(raw_plan.warnings)
        if not suite_matches:
            warnings.append(
                "role planner suite id did not match; model assignments ignored"
            )
        if local_rejected:
            warnings.append(
                "role planner returned unknown route or challenge identifiers"
            )
        reason = raw_plan.reason
        usage = dict(raw_plan.usage)
        source = "model" if model_assignments else "fallback"
        campaign_limits = _debit_aggregate_limits(
            suite.spec.campaign.limits,
            usage,
        )
    role_plan_document = _role_plan_document(
        suite_id=suite.spec.suite_id,
        policy=policy,
        source=source,
        decisions=decisions,
        rejected=rejected,
        warnings=warnings,
        reason=reason,
        usage=usage,
    )
    _atomic_write(
        role_plan_path,
        json.dumps(
            role_plan_document,
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )
        + "\n",
    )
    planned: list[BenchmarkPlannedChallenge] = []
    for item, entry_id in entry_items:
        decision = decisions[entry_id]
        entry_dir = inputs_root / entry_id
        values = _template_values(
            item=item,
            entry_id=entry_id,
            decision=decision,
        )
        prompt = _render_template(
            suite.spec.prompt_template,
            values,
            label="benchmark prompt",
        ).strip()
        title = _render_template(
            suite.spec.session_title_template,
            values,
            label="benchmark session title",
        ).strip()[:200] or item.title or item.challenge_id
        for relative, attachment_source in suite.task_template.attachment_paths:
            _copy_file(attachment_source, entry_dir / relative)
        task_path, challenge_path = _write_generated_task(
            suite=suite,
            item=item,
            entry_id=entry_id,
            title=title,
            decision=decision,
            prompt=prompt,
            entry_dir=entry_dir,
        )
        planned.append(
            BenchmarkPlannedChallenge(
                entry_id=entry_id,
                item=item,
                title=title,
                decision=decision,
                prompt=prompt,
                task_path=task_path,
                challenge_path=challenge_path,
            )
        )
    campaign_payload = {
        "schema_version": COMPETITION_CAMPAIGN_SCHEMA_VERSION,
        "campaign_id": suite.spec.suite_id,
        **suite.spec.campaign.model_dump(mode="json", exclude_none=False),
        "limits": campaign_limits.model_dump(mode="json", exclude_none=False),
        "tasks": [
            {
                "id": challenge.entry_id,
                "task": f"{challenge.entry_id}/task.yaml",
            }
            for challenge in planned
        ],
    }
    campaign_path = inputs_root / "campaign.yaml"
    _atomic_write(campaign_path, yaml.safe_dump(campaign_payload, sort_keys=True))
    campaign = load_competition_campaign(campaign_path)
    final_role_plan = BenchmarkRolePlan(
        suite_id=suite.spec.suite_id,
        policy=policy,
        source=source,
        assignments={
            entry_id: decision.route_id
            for entry_id, decision in decisions.items()
            if policy == "deterministic" or decision.source == "model"
        },
        assignment_reasons={
            entry_id: decision.reason
            for entry_id, decision in decisions.items()
            if decision.reason
        },
        rejected_assignments=tuple(dict.fromkeys(rejected)),
        warnings=tuple(dict.fromkeys(warnings)),
        reason=reason,
        usage=dict(usage),
    )
    return BenchmarkSuitePlan(
        suite=suite,
        challenges=tuple(planned),
        inputs_root=inputs_root,
        catalog_snapshot_path=snapshot_path,
        campaign_path=campaign_path,
        campaign=campaign,
        role_plan=final_role_plan,
        role_plan_path=role_plan_path,
        role_planner_model_assignments=model_assignments,
        role_planner_fallbacks=fallbacks,
        preflight_results=preflight_results,
    )


def _optional_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in {0, 1}:
        return bool(value)
    if isinstance(value, str):
        normalized = value.strip().casefold()
        if normalized in {"true", "1", "yes", "completed"}:
            return True
        if normalized in {"false", "0", "no", "incomplete", "pending"}:
            return False
    return None


def _optional_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return parsed if math.isfinite(parsed) else None


class BenchmarkSuiteHarness:
    """Expand a declarative challenge catalog into a durable parallel campaign."""

    def __init__(
        self,
        sessions_root: str | Path,
        *,
        transport: Any | None = None,
        provider_builder: Any | None = None,
        role_planner: BenchmarkRolePlanner | None = None,
        recover_on_start: bool = True,
    ) -> None:
        self.sessions_root = Path(sessions_root).expanduser().resolve()
        self.sessions_root.mkdir(parents=True, exist_ok=True)
        self.transport = transport
        self.provider_builder = provider_builder
        self.role_planner = role_planner
        self.recover_on_start = recover_on_start

    def prepare(
        self,
        suite_path: str | Path,
        *,
        resume: bool = False,
    ) -> BenchmarkSuitePlan:
        return _plan_benchmark_suite(
            load_benchmark_suite(suite_path),
            self.sessions_root,
            resume=resume,
            transport=self.transport,
            role_planner=self.role_planner,
        )

    def _close_target(
        self,
        suite: LoadedBenchmarkSuite,
        challenge: BenchmarkPlannedChallenge,
    ) -> dict[str, Any]:
        close_spec = suite.spec.close_targets
        if close_spec is None:
            return {"status": "not_configured"}
        values = _template_values(
            item=challenge.item,
            entry_id=challenge.entry_id,
            decision=challenge.decision,
        )
        try:
            query = {
                key: _render_template(
                    value,
                    values,
                    label="benchmark close query",
                )
                for key, value in close_spec.query.items()
            }
            body = {
                key: _render_template(
                    str(value),
                    values,
                    label="benchmark close body",
                )
                for key, value in close_spec.body.items()
            }
            response, attempts = request_with_retries(
                close_spec.method,
                close_spec.url,
                headers=close_spec.headers,
                query=query,
                json_body=body or None,
                retry=close_spec.retry,
                transport=self.transport,
                environment=suite.secret_values,
            )
        except Exception as exc:  # noqa: BLE001 - cleanup is recorded honestly
            return {
                "status": "failed",
                "attempts": close_spec.retry.max_attempts,
                "error": str(exc)[:1000],
            }
        if response.status in close_spec.accepted_http_statuses:
            return {
                "status": "closed",
                "attempts": attempts,
                "http_status": int(response.status),
            }
        return {
            "status": "failed",
            "attempts": attempts,
            "http_status": int(response.status),
            "error": f"benchmark target close returned HTTP {int(response.status)}",
        }

    def run(
        self,
        suite_path: str | Path,
        *,
        resume: bool = False,
        publication_overrides: Mapping[str, Any] | None = None,
    ) -> BenchmarkSuiteResult:
        plan = self.prepare(suite_path, resume=resume)
        by_entry = {item.entry_id: item for item in plan.challenges}
        cleanup_records: dict[str, dict[str, Any]] = {}
        task_finalized = None
        if plan.suite.spec.close_targets is not None:

            def record_cleanup(
                item: Any,
                outcome: CompetitionCampaignTaskResult,
            ) -> None:
                del outcome
                challenge = by_entry.get(str(item.entry_id))
                if challenge is not None:
                    cleanup_records[str(item.entry_id)] = self._close_target(
                        plan.suite,
                        challenge,
                    )

            task_finalized = record_cleanup
        manager_kwargs: dict[str, Any] = {
            "max_workers": plan.suite.spec.campaign.max_parallel,
            "recover_on_start": bool(resume and self.recover_on_start),
            "publication_overrides": dict(publication_overrides or {}),
        }
        if self.provider_builder is not None:
            manager_kwargs["provider_builder"] = self.provider_builder
        manager = ChallengeSessionManager(self.sessions_root, **manager_kwargs)
        try:
            campaign_result = CompetitionCampaignHarness(
                manager,
                task_finalized=task_finalized,
            ).run_loaded(plan.campaign, resume=resume)
        finally:
            manager.close()
        if plan.suite.spec.close_targets is not None:
            for task_result in campaign_result.results:
                challenge = by_entry.get(task_result.entry_id)
                if (
                    challenge is None
                    or task_result.entry_id in cleanup_records
                    or task_result.status
                    in {"skipped", "paused", "queued", "running"}
                ):
                    continue
                cleanup_records[task_result.entry_id] = self._close_target(
                    plan.suite,
                    challenge,
                )

        reconciliation_status: Literal["ok", "failed", "skipped"] = "skipped"
        reconciliation_error = ""
        reconciled_by_id: dict[str, BenchmarkCatalogItem] = {}
        if plan.suite.spec.reconcile_after_run:
            try:
                reconcile_spec = (
                    plan.suite.spec.reconcile_catalog
                    or plan.suite.spec.catalog
                )
                refreshed = fetch_benchmark_catalog(
                    reconcile_spec,
                    plan.suite.manifest_path.parent,
                    transport=self.transport,
                    environment=plan.suite.secret_values,
                )
            except Exception as exc:  # noqa: BLE001 - retain runtime truth
                reconciliation_status = "failed"
                reconciliation_error = str(exc)[:1000]
            else:
                reconciliation_status = "ok"
                reconciled_by_id = {
                    item.challenge_id: item for item in refreshed
                }
        outcome_by_entry = {
            task_result.entry_id: task_result
            for task_result in campaign_result.results
        }
        outcomes: list[BenchmarkChallengeOutcome] = []
        for challenge in plan.challenges:
            task_result = outcome_by_entry.get(challenge.entry_id)
            runtime_payload = (
                task_result.result if task_result and task_result.result else {}
            )
            reconciled = reconciled_by_id.get(challenge.item.challenge_id)
            official_fields = dict(reconciled.fields) if reconciled else {}
            official_completed = (
                _optional_bool(
                    official_fields.get(plan.suite.spec.catalog.completion_field)
                )
                if reconciliation_status == "ok"
                and plan.suite.spec.catalog.completion_field
                else None
            )
            official_score = (
                _optional_float(
                    official_fields.get(plan.suite.spec.catalog.score_field)
                )
                if reconciliation_status == "ok"
                and plan.suite.spec.catalog.score_field
                else None
            )
            official_max_score = (
                _optional_float(
                    official_fields.get(plan.suite.spec.catalog.max_score_field)
                )
                if reconciliation_status == "ok"
                and plan.suite.spec.catalog.max_score_field
                else None
            )
            outcomes.append(
                BenchmarkChallengeOutcome(
                    entry_id=challenge.entry_id,
                    challenge_id=challenge.item.challenge_id,
                    title=challenge.title,
                    preset_id=challenge.decision.preset_id,
                    role=challenge.decision.role,
                    task_type=challenge.decision.task_type,
                    capability_packs=challenge.decision.capability_packs,
                    route_id=challenge.decision.route_id,
                    route_source=challenge.decision.source,
                    route_reason=challenge.decision.reason,
                    session_id=task_result.session_id if task_result else "",
                    run_id=str(runtime_payload.get("run_id") or ""),
                    runtime_status=task_result.status if task_result else "missing",
                    runtime_accepted=(
                        bool(task_result.accepted) if task_result else False
                    ),
                    runtime_exit_code=(
                        int(task_result.exit_code) if task_result else 20
                    ),
                    answer=str(runtime_payload.get("answer") or ""),
                    confirmed_results=tuple(
                        str(item)
                        for item in (
                            runtime_payload.get("confirmed_results") or ()
                        )
                        if str(item)
                    ),
                    evaluator_disposition=str(
                        runtime_payload.get("official_disposition") or ""
                    ),
                    evaluator_completion=str(
                        runtime_payload.get("official_completion") or ""
                    ),
                    error=str(
                        task_result.error if task_result else "missing result"
                    ),
                    official_fields=official_fields,
                    official_completed=official_completed,
                    official_score=official_score,
                    official_max_score=official_max_score,
                    cleanup=cleanup_records.get(
                        challenge.entry_id,
                        {"status": "not_configured"},
                    ),
                )
            )
        runtime_succeeded = sum(
            item.runtime_exit_code == 0 for item in outcomes
        )
        runtime_failed = sum(item.runtime_exit_code >= 20 for item in outcomes)
        official_completed_count: int | None = None
        completed_max_score_total: float | None = None
        score_total: float | None = None
        if reconciliation_status == "ok":
            if plan.suite.spec.catalog.completion_field:
                official_completed_count = sum(
                    item.official_completed is True for item in outcomes
                )
            if plan.suite.spec.catalog.max_score_field:
                completed = [
                    item
                    for item in outcomes
                    if item.official_completed is True
                ]
                if all(item.official_max_score is not None for item in completed):
                    completed_max_score_total = float(
                        sum(
                            float(item.official_max_score or 0.0)
                            for item in completed
                        )
                    )
            if plan.suite.spec.catalog.score_field and all(
                item.official_score is not None for item in outcomes
            ):
                score_total = float(
                    sum(float(item.official_score or 0.0) for item in outcomes)
                )
        result_path = (
            self.sessions_root
            / f"{plan.suite.spec.suite_id}.benchmark-result.json"
        )
        result = BenchmarkSuiteResult(
            suite_id=plan.suite.spec.suite_id,
            status=campaign_result.status,
            exit_code=campaign_result.exit_code,
            challenge_count=len(outcomes),
            runtime_succeeded_count=runtime_succeeded,
            runtime_failed_count=runtime_failed,
            official_completed_count=official_completed_count,
            official_completed_max_score_total=completed_max_score_total,
            official_score_total=score_total,
            reconciliation_status=reconciliation_status,
            reconciliation_error=reconciliation_error,
            role_plan_path=str(plan.role_plan_path),
            role_planning_policy=plan.role_plan.policy,
            role_planner_model_assignments=plan.role_planner_model_assignments,
            role_planner_fallbacks=plan.role_planner_fallbacks,
            role_planner_usage=dict(plan.role_plan.usage),
            preflight_results=plan.preflight_results,
            catalog_snapshot_path=str(plan.catalog_snapshot_path),
            inputs_root=str(plan.inputs_root),
            campaign_result_path=campaign_result.result_path,
            result_path=str(result_path),
            results=tuple(outcomes),
        )
        _atomic_write(result_path, result.model_dump_json(indent=2) + "\n")
        return result


def benchmark_suite_result_payload(
    result: BenchmarkSuiteResult,
) -> dict[str, Any]:
    return result.model_dump(mode="json")


__all__ = [
    "BENCHMARK_SUITE_RESULT_SCHEMA_VERSION",
    "BENCHMARK_SUITE_SCHEMA_VERSION",
    "BenchmarkCampaignSettings",
    "BenchmarkChallengeOutcome",
    "BenchmarkPreflightSpec",
    "BenchmarkRoleRoute",
    "BenchmarkRoleRouting",
    "BenchmarkSuiteHarness",
    "BenchmarkSuitePlan",
    "BenchmarkSuiteResult",
    "BenchmarkSuiteSpec",
    "BenchmarkTargetCloseSpec",
    "LoadedBenchmarkSuite",
    "benchmark_suite_result_payload",
    "load_benchmark_suite",
    "run_benchmark_preflight",
]
