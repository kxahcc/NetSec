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

from .benchmark_campaign import BenchmarkSuiteHarness, load_benchmark_suite
from .competition_budget import CompetitionBudgetPolicy
from .competition_scheduler import CampaignSchedulerSpec


ABLATION_MANIFEST_SCHEMA_VERSION = "netsec.runtime_v3_benchmark_ablation/1"
ABLATION_PLAN_SCHEMA_VERSION = "netsec.runtime_v3_benchmark_ablation_plan/1"
ABLATION_SUMMARY_SCHEMA_VERSION = "netsec.runtime_v3_benchmark_ablation_summary/1"
_SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$")
_SAFE_REVISION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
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

    suite_payload = _load_yaml(suite_source)
    task_rel = Path(loaded.spec.task_template)
    task_source = loaded.task_template_path
    challenge_rel = task_rel.parent / Path(loaded.task_template.spec.challenge_file)
    challenge_source = loaded.task_template.challenge_path
    challenge_payload = _load_yaml(challenge_source)
    input_hashes: dict[str, str] = {"suite": _sha256(suite_source)}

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

        variant_challenge = copy.deepcopy(challenge_payload)
        context_policy = _apply_challenge_context_policy(variant_challenge, variant)
        applied["context_selection_policy"] = (
            context_policy
            if context_policy is not None
            else "disabled"
            if variant.disable_context_selection_policy
            else "inherited"
        )
        secret_env = str(variant_challenge.get("secret_env") or "").strip()
        if secret_env and not Path(secret_env).is_absolute():
            source_secret = (challenge_source.parent / secret_env).resolve()
            if source_secret.is_file():
                variant_challenge["secret_env"] = str(source_secret)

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
    estimated_cost = trace_metrics.get("estimated_cost_usd")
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
    campaign_path = str(payload.get("campaign_result_path") or "").strip()
    if campaign_path and Path(campaign_path).is_file():
        campaign = json.loads(Path(campaign_path).read_text(encoding="utf-8"))
        if isinstance(campaign, Mapping):
            metrics["continuations_granted"] = int(
                campaign.get("continuations_granted") or 0
            )
            metrics["scheduler_model_decisions"] = int(
                campaign.get("scheduler_model_decisions") or 0
            )
            metrics["scheduler_fallback_decisions"] = int(
                campaign.get("scheduler_fallback_decisions") or 0
            )
            scheduler_usage = campaign.get("scheduler_usage")
            if isinstance(scheduler_usage, Mapping):
                raw_cost = scheduler_usage.get("estimated_cost_usd")
                if isinstance(raw_cost, (int, float)) and not isinstance(raw_cost, bool):
                    metrics["scheduler_estimated_cost_usd"] = round(float(raw_cost), 6)
            policy = campaign.get("budget_policy")
            if isinstance(policy, Mapping):
                metrics["budget_policy_mode"] = str(policy.get("mode") or "")
            if campaign.get("scheduling_policy"):
                metrics["scheduling_policy"] = str(campaign["scheduling_policy"])
    coverage = {
        "bundle_count": sum(bundle is not None for _, bundle in paired),
        "expected_bundle_count": len(outcomes),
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
    )
    _atomic_write(output_path, summary.model_dump_json(indent=2) + "\n")
    return summary


def execute_ablation(plan: AblationPlan) -> AblationSummary:
    results: dict[str, str] = {}
    errors: dict[str, str] = {}
    for variant in plan.variants:
        try:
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
