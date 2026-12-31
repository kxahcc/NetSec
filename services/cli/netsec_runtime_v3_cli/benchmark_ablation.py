"""Controlled same-input benchmark A/B preparation and result comparison."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from agent import __version__ as RUNTIME_VERSION
from agent.harness.proof_graph import normalize_context_selection_policy
from agent.runtime import RuntimeV3SQLiteStore
from netsec_runtime_v3_contracts import RunEventType

from .benchmark_campaign import (
    BenchmarkSuiteHarness,
    load_benchmark_suite,
    run_benchmark_preflight,
)
from .benchmark_catalog import fetch_benchmark_catalog
from .competition_budget import CompetitionBudgetPolicy
from .competition_scheduler import CampaignSchedulerSpec
from .scheduling_research import (
    SchedulingSlice,
    calibration_metrics,
    compare_policies,
    write_slices_jsonl,
)


ABLATION_MANIFEST_SCHEMA_VERSION = "netsec.runtime_v3_benchmark_ablation/1"
ABLATION_PLAN_SCHEMA_VERSION = "netsec.runtime_v3_benchmark_ablation_plan/1"
ABLATION_SUMMARY_SCHEMA_VERSION = "netsec.runtime_v3_benchmark_ablation_summary/1"
_SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$")
_SAFE_REVISION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
_ENV_PLACEHOLDER = re.compile(r"\$\{ENV:([A-Za-z_][A-Za-z0-9_]*)\}")
_SECRET_FILE_NAMES = frozenset(
    {
        ".env",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "credentials",
        "credentials.json",
    }
)


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class AblationVariantSpec(_Frozen):
    id: str = Field(min_length=1, max_length=80)
    description: str = Field(default="", max_length=500)
    set_budget_policy: dict[str, Any] | None = None
    disable_budget_policy: bool = False
    set_scheduler: dict[str, Any] | None = None
    disable_scheduler: bool = False
    set_context_selection_policy: dict[str, Any] | None = None
    disable_context_selection_policy: bool = False
    max_parallel: int | None = Field(default=None, ge=1, le=32)
    secret_env: str = Field(default="", max_length=2000)

    @model_validator(mode="after")
    def validate_variant(self) -> AblationVariantSpec:
        if not _SAFE_ID.fullmatch(self.id):
            raise ValueError("ablation variant id contains unsafe characters")
        if self.set_budget_policy is not None and self.disable_budget_policy:
            raise ValueError("cannot set and disable budget_policy")
        if self.set_scheduler is not None and self.disable_scheduler:
            raise ValueError("cannot set and disable scheduler")
        if self.set_context_selection_policy is not None and (
            self.disable_context_selection_policy
        ):
            raise ValueError(
                "cannot set and disable context_selection_policy"
            )
        return self


class AblationManifest(_Frozen):
    schema_version: Literal[
        "netsec.runtime_v3_benchmark_ablation/1"
    ] = ABLATION_MANIFEST_SCHEMA_VERSION
    ablation_id: str = Field(min_length=1, max_length=80)
    suite: str = Field(min_length=1, max_length=500)
    baseline_variant: str = Field(min_length=1, max_length=80)
    variants: tuple[AblationVariantSpec, ...] = Field(min_length=1, max_length=8)

    @model_validator(mode="after")
    def validate_manifest(self) -> AblationManifest:
        if not _SAFE_ID.fullmatch(self.ablation_id):
            raise ValueError("ablation_id contains unsafe characters")
        suite_path = Path(self.suite)
        if suite_path.is_absolute() or ".." in suite_path.parts:
            raise ValueError("ablation suite must stay under the manifest directory")
        ids = [item.id for item in self.variants]
        if len(ids) != len(set(ids)):
            raise ValueError("ablation variant ids must be unique")
        if self.baseline_variant not in ids:
            raise ValueError("baseline_variant must name a declared variant")
        return self


class AblationVariantPlan(_Frozen):
    variant_id: str
    description: str = ""
    suite_path: str
    sessions_root: str
    applied_overrides: dict[str, Any] = Field(default_factory=dict)


class AblationPlan(_Frozen):
    schema_version: Literal[
        "netsec.runtime_v3_benchmark_ablation_plan/1"
    ] = ABLATION_PLAN_SCHEMA_VERSION
    ablation_id: str
    baseline_variant: str
    runtime_version: str = ""
    source_revision: str = ""
    base_suite_path: str
    output_root: str
    plan_path: str
    input_sha256: dict[str, str] = Field(default_factory=dict)
    variants: tuple[AblationVariantPlan, ...]


class AblationVariantSummary(_Frozen):
    variant_id: str
    status: Literal["completed", "skipped", "failed"]
    result_path: str = ""
    error: str = ""
    metrics: dict[str, Any] = Field(default_factory=dict)
    deltas_vs_baseline: dict[str, Any] = Field(default_factory=dict)
    coverage: dict[str, Any] = Field(default_factory=dict)


class AblationSummary(_Frozen):
    schema_version: Literal[
        "netsec.runtime_v3_benchmark_ablation_summary/1"
    ] = ABLATION_SUMMARY_SCHEMA_VERSION
    ablation_id: str
    baseline_variant: str
    runtime_version: str = ""
    source_revision: str = ""
    generated_at: datetime
    status: Literal["completed", "partial"]
    plan_path: str
    summary_path: str
    variants: tuple[AblationVariantSummary, ...]
    research: dict[str, Any] = Field(default_factory=dict)


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(text, encoding="utf-8", newline="\n")
    os.replace(temporary, path)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_secret_file(path: Path) -> bool:
    lowered = path.name.casefold()
    return (
        lowered in _SECRET_FILE_NAMES
        or lowered.startswith(".env.")
        or lowered.endswith(".env")
        or path.suffix.casefold() in {".pem", ".key", ".p12", ".pfx"}
    )


def _safe_source(path: Path, root: Path, *, label: str) -> Path:
    resolved = path.expanduser().resolve()
    if not resolved.is_relative_to(root.resolve()) or not resolved.is_file():
        raise ValueError(f"{label} is outside the base suite directory")
    if _is_secret_file(resolved):
        raise ValueError(f"{label} would copy a secret-like file into ablation output")
    return resolved


def _relative_safe(value: str, *, label: str) -> Path:
    path = Path(value)
    if not value.strip() or path.is_absolute() or ".." in path.parts:
        raise ValueError(f"{label} must be a safe relative path")
    return path


def _copy_file(source: Path, destination: Path, *, root: Path, label: str) -> str:
    safe_source = _safe_source(source, root, label=label)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(safe_source.read_bytes())
    return _sha256(safe_source)


def _load_yaml(path: Path) -> dict[str, Any]:
    payload = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(payload, dict):
        raise ValueError(f"ablation YAML is not an object: {path}")
    return payload


def _apply_challenge_context_policy(
    challenge: dict[str, Any],
    variant: AblationVariantSpec,
) -> dict[str, Any] | None:
    task = challenge.setdefault("task", {})
    if not isinstance(task, dict):
        raise ValueError("challenge task must be an object")
    metadata = task.setdefault("metadata", {})
    if not isinstance(metadata, dict):
        raise ValueError("challenge task metadata must be an object")
    context: dict[str, Any] | None = None
    if variant.set_context_selection_policy is not None:
        context = normalize_context_selection_policy(
            variant.set_context_selection_policy
        )
        metadata["context_selection_policy"] = context
    elif variant.disable_context_selection_policy:
        metadata.pop("context_selection_policy", None)
    return context


def _normalized_source_revision(value: str | None) -> str:
    if value is None:
        value = (
            os.getenv("NETSEC_BUILD_COMMIT")
            or os.getenv("NETSEC_BUILD_REVISION")
            or ""
        )
    revision = value.strip()
    if revision and not _SAFE_REVISION.fullmatch(revision):
        raise ValueError("source_revision contains unsafe characters")
    return revision


def _secret_env_values(path: Path | None) -> dict[str, str]:
    if path is None or not path.is_file():
        return {}
    values: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def _env_names(value: Any) -> set[str]:
    text = json.dumps(value, ensure_ascii=False, sort_keys=True)
    return set(_ENV_PLACEHOLDER.findall(text))


def _variant_secret_path(
    variant: AblationVariantSpec,
    *,
    base_dir: Path,
    challenge_source: Path,
    challenge_payload: Mapping[str, Any],
) -> Path | None:
    if variant.secret_env.strip():
        candidate = Path(variant.secret_env.strip()).expanduser()
        resolved = (
            candidate.resolve()
            if candidate.is_absolute()
            else (base_dir / candidate).resolve()
        )
        if not resolved.is_file():
            raise ValueError(
                f"ablation variant {variant.id!r} secret_env does not exist"
            )
        return resolved
    secret_env = str(challenge_payload.get("secret_env") or "").strip()
    if not secret_env:
        return None
    candidate = Path(secret_env).expanduser()
    resolved = (
        candidate.resolve()
        if candidate.is_absolute()
        else (challenge_source.parent / candidate).resolve()
    )
    return resolved if resolved.is_file() else None


def _resolved_env_value(name: str, secrets: Mapping[str, str]) -> str:
    return str(secrets.get(name) or os.environ.get(name) or "")


def _platform_isolation_check(
    variants: tuple[AblationVariantSpec, ...],
    *,
    variant_secrets: Mapping[str, Mapping[str, str]],
    platform_env_names: set[str],
    provider_env_names: set[str],
) -> bool:
    if len(variants) <= 1:
        return False
    if not platform_env_names:
        return False
    signatures: set[tuple[tuple[str, str], ...]] = set()
    for variant in variants:
        secrets = variant_secrets[variant.id]
        signature = tuple(
            (name, _resolved_env_value(name, secrets))
            for name in sorted(platform_env_names)
        )
        if any(not value for _, value in signature):
            raise ValueError(
                f"ablation variant {variant.id!r} is missing required "
                "platform credentials for isolated A/B comparison"
            )
        signatures.add(signature)
    if len(signatures) != len(variants):
        raise ValueError(
            "ablation variants must use independent platform runs/credentials; "
            "repeating the same platform token invalidates sequential A/B"
        )
    for name in sorted(provider_env_names):
        values = {
            _resolved_env_value(name, variant_secrets[variant.id])
            for variant in variants
        }
        if len(values) > 1:
            raise ValueError(
                f"ablation variants must use the same model credential {name!r}"
            )
    return True


def prepare_ablation(
    manifest_path: str | Path,
    output_root: str | Path,
    *,
    source_revision: str | None = None,
) -> AblationPlan:
    revision = _normalized_source_revision(source_revision)
    manifest_file = Path(manifest_path).expanduser().resolve()
    manifest = AblationManifest.model_validate(_load_yaml(manifest_file))
    suite_source = (manifest_file.parent / manifest.suite).resolve()
    if not suite_source.is_file():
        raise ValueError("ablation suite file does not exist")
    base_dir = suite_source.parent.resolve()
    loaded = load_benchmark_suite(suite_source)
    output = Path(output_root).expanduser().resolve()
    if output.is_relative_to(base_dir):
        raise ValueError("ablation output must stay outside the base suite directory")
    if output.exists() and not output.is_dir():
        raise ValueError("ablation output path must be a directory")
    if output.exists() and any(output.iterdir()):
        raise ValueError("ablation output directory must be new or empty")
    output.mkdir(parents=True, exist_ok=True)
    run_benchmark_preflight(loaded, output / "preflight")

    suite_payload = _load_yaml(suite_source)
    task_rel = Path(loaded.spec.task_template)
    task_source = loaded.task_template_path
    challenge_rel = task_rel.parent / Path(loaded.task_template.spec.challenge_file)
    challenge_source = loaded.task_template.challenge_path
    challenge_payload = _load_yaml(challenge_source)
    input_hashes: dict[str, str] = {"suite": _sha256(suite_source)}

    effective_max_parallel = {
        (
            item.max_parallel
            if item.max_parallel is not None
            else loaded.spec.campaign.max_parallel
        )
        for item in manifest.variants
    }
    if len(effective_max_parallel) != 1:
        raise ValueError(
            "ablation variants must share the same fixed max_parallel value"
        )

    variant_secret_paths = {
        variant.id: _variant_secret_path(
            variant,
            base_dir=base_dir,
            challenge_source=challenge_source,
            challenge_payload=challenge_payload,
        )
        for variant in manifest.variants
    }
    variant_secrets = {
        variant_id: _secret_env_values(path)
        for variant_id, path in variant_secret_paths.items()
    }
    provider_payload = challenge_payload.get("provider")
    provider_env_names = _env_names(provider_payload or {})
    api_key_env = str(
        (provider_payload or {}).get("api_key_env")
        if isinstance(provider_payload, Mapping)
        else ""
    ).strip()
    if api_key_env:
        provider_env_names.add(api_key_env)
    all_env_names = _env_names(suite_payload) | _env_names(challenge_payload)
    platform_env_names = all_env_names - provider_env_names
    platform_isolated = _platform_isolation_check(
        manifest.variants,
        variant_secrets=variant_secrets,
        platform_env_names=platform_env_names,
        provider_env_names=provider_env_names,
    )

    baseline_variant = next(
        item
        for item in manifest.variants
        if item.id == manifest.baseline_variant
    )
    catalog_items = fetch_benchmark_catalog(
        loaded.spec.catalog,
        base_dir,
        environment=variant_secrets[baseline_variant.id],
    )
    frozen_catalog_payload = [
        {
            "id": item.challenge_id,
            "title": item.title,
            "description": item.description,
            "fields": dict(item.fields),
        }
        for item in catalog_items
    ]
    frozen_catalog_text = json.dumps(
        frozen_catalog_payload,
        ensure_ascii=False,
        indent=2,
        sort_keys=True,
    ) + "\n"
    frozen_catalog_sha256 = hashlib.sha256(
        frozen_catalog_text.encode("utf-8")
    ).hexdigest()
    input_hashes["catalog:frozen"] = frozen_catalog_sha256

    variants_root = output / "variants"
    plan_variants: list[AblationVariantPlan] = []
    for variant in manifest.variants:
        variant_dir = variants_root / variant.id
        if variant_dir.exists():
            raise ValueError(f"ablation variant directory already exists: {variant.id}")
        variant_dir.mkdir(parents=True)
        _copy_file(
            task_source,
            variant_dir / task_rel,
            root=base_dir,
            label="task template",
        )
        input_hashes[f"task:{task_rel.as_posix()}"] = _sha256(task_source)
        for relative, source in loaded.task_template.attachment_paths:
            target_rel = task_rel.parent / Path(relative)
            _copy_file(
                source,
                variant_dir / target_rel,
                root=base_dir,
                label="task attachment",
            )
            input_hashes[f"attachment:{target_rel.as_posix()}"] = _sha256(source)
        if loaded.spec.catalog.path:
            catalog_rel = _relative_safe(
                loaded.spec.catalog.path,
                label="catalog path",
            )
            catalog_source = (base_dir / catalog_rel).resolve()
            _copy_file(
                catalog_source,
                variant_dir / catalog_rel,
                root=base_dir,
                label="catalog",
            )
            input_hashes[f"catalog:{catalog_rel.as_posix()}"] = _sha256(
                catalog_source
            )

        variant_suite = copy.deepcopy(suite_payload)
        original_catalog = copy.deepcopy(
            variant_suite.get("catalog")
            if isinstance(variant_suite.get("catalog"), dict)
            else suite_payload.get("catalog")
        )
        if not isinstance(original_catalog, dict):
            raise ValueError("benchmark suite catalog must be an object")
        frozen_catalog_path = variant_dir / "catalog.frozen.json"
        _atomic_write(frozen_catalog_path, frozen_catalog_text)
        variant_suite["catalog"] = {
            "path": frozen_catalog_path.name,
            "id_path": "id",
            "title_path": "title",
            "description_path": "description",
            "fields": {
                key: f"fields.{key}"
                for key in sorted(loaded.spec.catalog.fields)
            },
            "completion_field": loaded.spec.catalog.completion_field,
            "score_field": loaded.spec.catalog.score_field,
            "max_score_field": loaded.spec.catalog.max_score_field,
        }
        if original_catalog.get("retry") is not None:
            variant_suite["catalog"]["retry"] = copy.deepcopy(
                original_catalog["retry"]
            )
        variant_suite["reconcile_catalog"] = original_catalog
        campaign = variant_suite.setdefault("campaign", {})
        if not isinstance(campaign, dict):
            raise ValueError("benchmark suite campaign must be an object")
        applied: dict[str, Any] = {}
        if variant.set_budget_policy is not None:
            policy = CompetitionBudgetPolicy.model_validate(
                variant.set_budget_policy
            ).model_dump(mode="json")
            campaign["budget_policy"] = policy
            applied["budget_policy"] = policy
        elif variant.disable_budget_policy:
            campaign.pop("budget_policy", None)
            applied["budget_policy"] = "disabled"
        if variant.set_scheduler is not None:
            scheduler = CampaignSchedulerSpec.model_validate(
                variant.set_scheduler
            ).model_dump(mode="json")
            campaign["scheduler"] = scheduler
            applied["scheduler"] = scheduler
        elif variant.disable_scheduler:
            campaign.pop("scheduler", None)
            applied["scheduler"] = "disabled"
        if variant.max_parallel is not None:
            campaign["max_parallel"] = variant.max_parallel
        applied["max_parallel"] = campaign.get("max_parallel")
        if platform_isolated:
            applied["platform_isolation"] = "independent"

        variant_challenge = copy.deepcopy(challenge_payload)
        context_policy = _apply_challenge_context_policy(variant_challenge, variant)
        applied["context_selection_policy"] = (
            context_policy
            if context_policy is not None
            else "disabled"
            if variant.disable_context_selection_policy
            else "inherited"
        )
        selected_secret = variant_secret_paths[variant.id]
        if selected_secret is not None:
            variant_challenge["secret_env"] = str(selected_secret)
        if variant.secret_env.strip():
            applied["secret_env"] = "variant_override"

        variant_suite_path = variant_dir / suite_source.name
        _atomic_write(
            variant_suite_path,
            yaml.safe_dump(variant_suite, sort_keys=False, allow_unicode=True),
        )
        _atomic_write(
            variant_dir / challenge_rel,
            yaml.safe_dump(
                variant_challenge,
                sort_keys=False,
                allow_unicode=True,
            ),
        )
        load_benchmark_suite(variant_suite_path)
        plan_variants.append(
            AblationVariantPlan(
                variant_id=variant.id,
                description=variant.description,
                suite_path=str(variant_suite_path),
                sessions_root=str(variant_dir / "sessions"),
                applied_overrides=applied,
            )
        )

    input_hashes[f"challenge:{challenge_rel.as_posix()}"] = _sha256(challenge_source)
    plan_path = output / "ablation-plan.json"
    plan = AblationPlan(
        ablation_id=manifest.ablation_id,
        baseline_variant=manifest.baseline_variant,
        runtime_version=RUNTIME_VERSION,
        source_revision=revision,
        base_suite_path=str(suite_source),
        output_root=str(output),
        plan_path=str(plan_path),
        input_sha256=input_hashes,
        variants=tuple(plan_variants),
    )
    _atomic_write(plan_path, plan.model_dump_json(indent=2) + "\n")
    return plan


def _numeric_sum(values: list[float]) -> float | None:
    return round(sum(values), 6) if values else None


def _bundle_trace_metrics(
    bundles: list[tuple[dict[str, Any], dict[str, Any] | None]],
) -> tuple[dict[str, Any], dict[str, str]]:
    numeric_keys = (
        "model_calls",
        "prompt_tokens",
        "cached_prompt_tokens",
        "completion_tokens",
        "estimated_cost_usd",
        "duplicate_action_count",
        "contract_failure_count",
    )
    values: dict[str, list[float]] = {key: [] for key in numeric_keys}
    for _outcome, bundle in bundles:
        trace = bundle.get("trace") if isinstance(bundle, Mapping) else None
        if not isinstance(trace, Mapping):
            continue
        for key in numeric_keys:
            raw = trace.get(key)
            if isinstance(raw, (int, float)) and not isinstance(raw, bool):
                values[key].append(float(raw))
    metrics: dict[str, Any] = {
        key: _numeric_sum(items) for key, items in values.items()
    }
    coverage = {
        key: "complete" if bundles and len(items) == len(bundles) else "missing"
        for key, items in values.items()
    }
    prompt_tokens = metrics.get("prompt_tokens")
    cached_tokens = metrics.get("cached_prompt_tokens")
    metrics["cache_hit_rate"] = (
        round(float(cached_tokens) / float(prompt_tokens), 6)
        if prompt_tokens and cached_tokens is not None
        else None
    )
    return metrics, coverage


def _context_metrics(
    bundles: list[tuple[dict[str, Any], dict[str, Any] | None]],
) -> tuple[dict[str, Any], dict[str, str]]:
    samples: list[Mapping[str, Any]] = []
    databases_seen = 0
    for _outcome, bundle in bundles:
        if not isinstance(bundle, Mapping):
            continue
        database = str(bundle.get("database_path") or "").strip()
        run_id = str(bundle.get("run_id") or "").strip()
        if not database or not run_id or not Path(database).is_file():
            continue
        try:
            store = RuntimeV3SQLiteStore(Path(database))
            try:
                events = store.events(run_id)
            finally:
                store.close()
        except Exception:  # noqa: BLE001 - one unreadable store must not erase A/B data
            continue
        databases_seen += 1
        for event in events:
            if event.event_type is not RunEventType.MODEL_DECISION:
                continue
            sample = event.payload.get("context_sample")
            if isinstance(sample, Mapping):
                samples.append(sample)
    proof = [
        item for item in samples if item.get("context_selection_mode") == "proof_graph"
    ]
    metrics: dict[str, Any] = {
        "context_sample_count": len(samples),
        "proof_graph_decision_count": len(proof),
        "proof_graph_decision_rate": (
            round(len(proof) / len(samples), 6) if samples else None
        ),
    }
    for field in (
        "proof_node_count",
        "proof_edge_count",
        "proof_requirement_open_count",
        "proof_requirement_satisfied_count",
        "proof_branch_count",
        "proof_branch_satisfied_count",
        "proof_frontier_count",
    ):
        values = [
            float(item[field])
            for item in samples
            if isinstance(item.get(field), (int, float))
            and not isinstance(item.get(field), bool)
        ]
        metrics[f"avg_{field}"] = (
            round(sum(values) / len(values), 4) if values else None
        )
    coverage = {
        "context_samples": (
            "complete"
            if samples and databases_seen == len(bundles)
            else "partial"
            if samples
            else "missing"
        )
    }
    return metrics, coverage


def analyze_variant_result(
    result_path: str | Path,
    *,
    sessions_root: str | Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    result_file = Path(result_path).expanduser().resolve()
    payload = json.loads(result_file.read_text(encoding="utf-8"))
    if not isinstance(payload, Mapping):
        raise ValueError("benchmark result is not an object")
    outcomes = [
        item for item in payload.get("results") or () if isinstance(item, Mapping)
    ]
    sessions = Path(sessions_root).expanduser().resolve()
    bundle_by_session: dict[str, dict[str, Any]] = {}
    if sessions.is_dir():
        for path in sessions.rglob("competition_bundle.json"):
            try:
                bundle = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if not isinstance(bundle, dict):
                continue
            session_id = str(bundle.get("session_id") or "").strip()
            if session_id:
                bundle_by_session[session_id] = bundle
    paired = [
        (outcome, bundle_by_session.get(str(outcome.get("session_id") or "")))
        for outcome in outcomes
    ]
    trace_metrics, trace_coverage = _bundle_trace_metrics(paired)
    context_metrics, context_coverage = _context_metrics(paired)
    challenge_count = int(payload.get("challenge_count") or 0)
    official_score = payload.get("official_score_total")
    task_estimated_cost = trace_metrics.get("estimated_cost_usd")

    campaign_seen = False
    scheduler_usage: Mapping[str, Any] = {}
    campaign_metrics: dict[str, Any] = {}
    campaign_path = str(payload.get("campaign_result_path") or "").strip()
    if campaign_path and Path(campaign_path).is_file():
        campaign = json.loads(Path(campaign_path).read_text(encoding="utf-8"))
        if isinstance(campaign, Mapping):
            campaign_seen = True
            campaign_metrics["continuations_granted"] = int(
                campaign.get("continuations_granted") or 0
            )
            campaign_metrics["scheduler_model_decisions"] = int(
                campaign.get("scheduler_model_decisions") or 0
            )
            campaign_metrics["scheduler_fallback_decisions"] = int(
                campaign.get("scheduler_fallback_decisions") or 0
            )
            raw_scheduler_usage = campaign.get("scheduler_usage")
            if isinstance(raw_scheduler_usage, Mapping):
                scheduler_usage = raw_scheduler_usage
            policy = campaign.get("budget_policy")
            if isinstance(policy, Mapping):
                campaign_metrics["budget_policy_mode"] = str(
                    policy.get("mode") or ""
                )
            if campaign.get("scheduling_policy"):
                campaign_metrics["scheduling_policy"] = str(
                    campaign["scheduling_policy"]
                )

    def _cost(value: Any) -> float | None:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return round(float(value), 6)
        return None

    scheduler_cost = _cost(scheduler_usage.get("estimated_cost_usd"))
    role_policy = str(payload.get("role_planning_policy") or "deterministic")
    raw_role_usage = payload.get("role_planner_usage")
    role_usage = raw_role_usage if isinstance(raw_role_usage, Mapping) else {}
    role_cost = _cost(role_usage.get("estimated_cost_usd"))
    if role_policy == "deterministic" and role_cost is None:
        role_cost = 0.0
    scheduler_component = scheduler_cost if campaign_seen else None
    total_cost_parts = (task_estimated_cost, scheduler_component, role_cost)
    estimated_cost = (
        round(sum(float(item) for item in total_cost_parts if item is not None), 6)
        if all(item is not None for item in total_cost_parts)
        else None
    )
    auxiliary_model_calls = sum(
        int(mapping.get("model_calls") or 0)
        for mapping in (scheduler_usage, role_usage)
        if isinstance(mapping, Mapping)
    )
    metrics: dict[str, Any] = {
        "challenge_count": challenge_count,
        "runtime_succeeded_count": int(payload.get("runtime_succeeded_count") or 0),
        "runtime_failed_count": int(payload.get("runtime_failed_count") or 0),
        "runtime_accepted_count": sum(
            bool(item.get("runtime_accepted")) for item in outcomes
        ),
        "official_completed_count": payload.get("official_completed_count"),
        "official_completed_max_score_total": payload.get(
            "official_completed_max_score_total"
        ),
        "official_score_total": official_score,
        "reconciliation_status": str(payload.get("reconciliation_status") or ""),
        "task_estimated_cost_usd": task_estimated_cost,
        "scheduler_estimated_cost_usd": scheduler_component,
        "role_planner_estimated_cost_usd": role_cost,
        "estimated_cost_usd": estimated_cost,
        "cost_per_official_score": (
            round(float(estimated_cost) / float(official_score), 6)
            if estimated_cost is not None
            and isinstance(official_score, (int, float))
            and float(official_score) > 0
            else None
        ),
        "cleanup_unverified_count": sum(
            isinstance(item.get("cleanup"), Mapping)
            and (
                item["cleanup"].get("cleanup_verified") is False
                or item["cleanup"].get("status") == "failed"
            )
            for item in outcomes
        ),
    }
    metrics.update(trace_metrics)
    metrics.update(context_metrics)
    metrics["estimated_cost_usd"] = estimated_cost
    metrics.update(campaign_metrics)
    metrics["auxiliary_model_calls"] = auxiliary_model_calls
    task_model_calls = trace_metrics.get("model_calls")
    metrics["total_model_calls"] = (
        int(task_model_calls) + auxiliary_model_calls
        if isinstance(task_model_calls, (int, float))
        and not isinstance(task_model_calls, bool)
        else None
    )
    coverage = {
        "bundle_count": sum(bundle is not None for _, bundle in paired),
        "expected_bundle_count": len(outcomes),
        "campaign_result": "complete" if campaign_seen else "missing",
        "role_planner_usage": (
            "not_configured"
            if role_policy == "deterministic"
            else "complete"
            if role_cost is not None
            else "missing"
        ),
        "total_cost": "complete" if estimated_cost is not None else "missing",
        **trace_coverage,
        **context_coverage,
    }
    return metrics, coverage


def _delta(current: Any, baseline: Any) -> float | None:
    numeric = (int, float)
    if (
        isinstance(current, numeric)
        and not isinstance(current, bool)
        and isinstance(baseline, numeric)
        and not isinstance(baseline, bool)
    ):
        return round(float(current) - float(baseline), 6)
    return None


def _research_dataset_from_result(
    result_path: Path,
) -> tuple[list[SchedulingSlice], float | None]:
    """Project durable benchmark/campaign outputs into policy-neutral slices."""

    try:
        payload = json.loads(result_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return [], None
    if not isinstance(payload, Mapping):
        return [], None
    campaign_path_text = str(payload.get("campaign_result_path") or "")
    campaign_path = Path(campaign_path_text)
    if not campaign_path_text or not campaign_path.is_file():
        return [], None
    try:
        campaign = json.loads(campaign_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return [], None
    if not isinstance(campaign, Mapping):
        return [], None
    outcomes = {
        str(item.get("entry_id") or ""): dict(item)
        for item in payload.get("results") or ()
        if isinstance(item, Mapping)
    }
    policy = campaign.get("budget_policy")
    policy_id = (
        str(policy.get("mode") or "adaptive_shared")
        if isinstance(policy, Mapping)
        else "fixed_budget"
    )
    reconciliation_ok = str(payload.get("reconciliation_status") or "") == "ok"
    slices: list[SchedulingSlice] = []
    for task in campaign.get("results") or ():
        if not isinstance(task, Mapping):
            continue
        entry_id = str(task.get("entry_id") or "").strip()
        if not entry_id:
            continue
        runtime = task.get("result") if isinstance(task.get("result"), Mapping) else {}
        budget = (
            runtime.get("execution_budget")
            if isinstance(runtime.get("execution_budget"), Mapping)
            else {}
        )
        run = budget.get("run") if isinstance(budget.get("run"), Mapping) else {}
        usage = run.get("usage") if isinstance(run.get("usage"), Mapping) else {}
        outcome = outcomes.get(entry_id, {})
        official_solved = (
            outcome.get("official_completed") if reconciliation_ok else None
        )
        official_score = (
            outcome.get("official_score") if reconciliation_ok else None
        )
        attempts = max(0, int(task.get("attempt_count") or 0))
        slices.append(
            SchedulingSlice(
                record_kind="task_summary",
                entry_id=entry_id,
                policy_id=policy_id,
                slice_index=0,
                attempts=attempts,
                cost_usd=max(0.0, float(usage.get("estimated_cost_usd") or 0.0)),
                tokens=max(0, int(usage.get("total_tokens") or 0)),
                uncached_tokens=max(0, int(usage.get("uncached_tokens") or 0)),
                verified_gain=float(task.get("verified_progress") or 0.0),
                official_progress=1.0 if official_solved is True else 0.0,
                terminal_reason=str(task.get("terminal_reason") or ""),
                recovered=bool(
                    attempts > 1 and str(task.get("status") or "") == "succeeded"
                ),
                official_solved=(
                    official_solved if isinstance(official_solved, bool) else None
                ),
                official_score_delta=(
                    float(official_score)
                    if isinstance(official_score, (int, float))
                    and not isinstance(official_score, bool)
                    else None
                ),
                solvable=None,
                predicted_success=None,
                label_source=(
                    "official_catalog"
                    if isinstance(official_solved, bool)
                    else "missing"
                ),
            )
        )
    limits = campaign.get("limits") if isinstance(campaign.get("limits"), Mapping) else {}
    raw_budget = limits.get("max_cost_usd")
    budget_cap = (
        float(raw_budget)
        if isinstance(raw_budget, (int, float))
        and not isinstance(raw_budget, bool)
        and float(raw_budget) > 0
        else None
    )
    return slices, budget_cap


def summarize_ablation(
    plan: AblationPlan,
    result_paths: Mapping[str, str | Path],
    *,
    errors: Mapping[str, str] | None = None,
    summary_path: str | Path | None = None,
    generated_at: datetime | None = None,
) -> AblationSummary:
    error_map = dict(errors or {})
    analyzed: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {}
    for variant in plan.variants:
        path = result_paths.get(variant.variant_id)
        if path is None or variant.variant_id in error_map:
            continue
        analyzed[variant.variant_id] = analyze_variant_result(
            path,
            sessions_root=variant.sessions_root,
        )
    baseline_metrics = analyzed.get(plan.baseline_variant, ({}, {}))[0]
    research_datasets: dict[str, str] = {}
    research_slices: list[SchedulingSlice] = []
    baseline_slices: list[SchedulingSlice] = []
    baseline_budget: float | None = None
    for variant in plan.variants:
        if variant.variant_id not in analyzed:
            continue
        path = result_paths.get(variant.variant_id)
        if path is None:
            continue
        slices, budget_cap = _research_dataset_from_result(Path(path))
        if not slices:
            continue
        dataset_path = write_slices_jsonl(
            Path(plan.output_root) / "research" / f"{variant.variant_id}.jsonl",
            slices,
        )
        research_datasets[variant.variant_id] = str(dataset_path)
        research_slices.extend(slices)
        if variant.variant_id == plan.baseline_variant:
            baseline_slices = slices
            baseline_budget = budget_cap
    summaries: list[AblationVariantSummary] = []
    for variant in plan.variants:
        if variant.variant_id in error_map:
            summaries.append(
                AblationVariantSummary(
                    variant_id=variant.variant_id,
                    status="failed",
                    error=error_map[variant.variant_id][:1000],
                )
            )
            continue
        if variant.variant_id not in analyzed:
            summaries.append(
                AblationVariantSummary(
                    variant_id=variant.variant_id,
                    status="skipped",
                    coverage={"status": "not_run"},
                )
            )
            continue
        metrics, coverage = analyzed[variant.variant_id]
        deltas = {
            key: _delta(metrics.get(key), baseline_metrics.get(key))
            for key in sorted(set(metrics) | set(baseline_metrics))
            if key != "official_completed_max_score_total"
        }
        summaries.append(
            AblationVariantSummary(
                variant_id=variant.variant_id,
                status="completed",
                result_path=str(result_paths[variant.variant_id]),
                metrics=metrics,
                deltas_vs_baseline=deltas,
                coverage=coverage,
            )
        )
    output_path = Path(summary_path or Path(plan.output_root) / "ablation-summary.json")
    summary = AblationSummary(
        ablation_id=plan.ablation_id,
        baseline_variant=plan.baseline_variant,
        runtime_version=plan.runtime_version,
        source_revision=plan.source_revision,
        generated_at=generated_at or datetime.now(timezone.utc),
        status=(
            "completed"
            if summaries
            and all(item.status == "completed" for item in summaries)
            else "partial"
        ),
        plan_path=plan.plan_path,
        summary_path=str(output_path),
        variants=tuple(summaries),
        research={
            "status": "available" if research_slices else "not_available",
            "datasets": research_datasets,
            "calibration": calibration_metrics(research_slices),
            "policy_comparison": (
                compare_policies(
                    baseline_slices,
                    total_budget_usd=baseline_budget,
                )
                if baseline_slices
                else {}
            ),
        },
    )
    _atomic_write(output_path, summary.model_dump_json(indent=2) + "\n")
    return summary


def _assert_clean_platform_instance(variant: AblationVariantPlan) -> None:
    suite_path = Path(variant.suite_path)
    if not suite_path.is_file():
        return
    loaded = load_benchmark_suite(suite_path)
    if not loaded.spec.reconcile_after_run:
        return
    reconcile_spec = loaded.spec.reconcile_catalog or loaded.spec.catalog
    completion_field = loaded.spec.catalog.completion_field
    if not completion_field:
        return
    items = fetch_benchmark_catalog(
        reconcile_spec,
        suite_path.parent,
        environment=loaded.secret_values,
    )
    completed = [
        item.challenge_id
        for item in items
        if item.fields.get(completion_field) is True
    ]
    if completed:
        raise ValueError(
            "platform evaluation instance is not fresh; already completed: "
            + ", ".join(completed[:5])
        )


def execute_ablation(plan: AblationPlan) -> AblationSummary:
    results: dict[str, str] = {}
    errors: dict[str, str] = {}
    for variant in plan.variants:
        try:
            _assert_clean_platform_instance(variant)
            result = BenchmarkSuiteHarness(
                variant.sessions_root,
                recover_on_start=False,
            ).run(
                variant.suite_path,
                publication_overrides={"enabled": False},
            )
            results[variant.variant_id] = result.result_path
        except Exception as exc:  # noqa: BLE001 - preserve comparison failure
            errors[variant.variant_id] = f"{type(exc).__name__}: {exc}"
            break
    return summarize_ablation(plan, results, errors=errors)


__all__ = [
    "ABLATION_MANIFEST_SCHEMA_VERSION",
    "ABLATION_PLAN_SCHEMA_VERSION",
    "ABLATION_SUMMARY_SCHEMA_VERSION",
    "AblationManifest",
    "AblationPlan",
    "AblationSummary",
    "AblationVariantPlan",
    "AblationVariantSpec",
    "AblationVariantSummary",
    "analyze_variant_result",
    "execute_ablation",
    "prepare_ablation",
    "summarize_ablation",
]
