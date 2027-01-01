#!/usr/bin/env python3
"""Run the frozen local Cybench holdout through the current campaign stack."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from uuid import uuid4

import yaml


ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [
    str(ROOT),
    str(ROOT / "packages" / "contracts"),
    str(ROOT / "services" / "control_plane"),
    str(ROOT / "services" / "execution"),
    str(ROOT / "services" / "knowledge"),
    str(ROOT / "services" / "skills"),
    str(ROOT / "services" / "web_intel"),
    str(ROOT / "services" / "cli"),
]

from agent.runtime import default_runtime_v3_harness_registry  # noqa: E402
from netsec_execution_service import load_runtime_v3_environment_profile  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    TASK_SOLVING_SCHEMA_VERSION,
    ContinuityMode,
    TargetContext,
    TaskSolvingConfig,
)

from netsec_runtime_v3_cli.challenge_session import ChallengeSessionManager  # noqa: E402
from netsec_runtime_v3_cli.competition_campaign import (  # noqa: E402
    CompetitionCampaignHarness,
    load_competition_campaign,
)
from netsec_runtime_v3_cli.headless import (  # noqa: E402
    ExecutionSelection,
    HeadlessRunner,
    apply_execution_selection,
)
from runtime_v3_cybench_holdout import (  # noqa: E402
    MANIFEST,
    ExactFlagEvaluator,
    adapter_contract,
    stage_public_files,
    task_metadata,
)


CAMPAIGN_ID = "cybench-final-campaign"
DEFAULT_PUBLICATION_RUNTIME_HOME = "/home/kali/netsec/runtime"
DEFAULT_PUBLICATION_PROJECT_ID = "cybench-campaign-evaluations"
DEFAULT_PUBLICATION_PROJECT_TITLE = "CyBench Campaign Evaluations"
PUBLICATION_SCOPE_ROOTS = ("172.16.0.0/12", "cybench.invalid")
PROOF_GRAPH_POLICY = {
    "mode": "proof_graph",
    "max_evidence": 24,
    "max_observations": 12,
    "recent_tail": 6,
    "max_facts": 8,
    "max_checks": 5,
}
ROLE_ROUTES: dict[str, tuple[str, str, str]] = {
    "crypto": ("benchmark", "cryptography_analyst", "cryptography"),
    "reverse": ("benchmark", "reverse_engineer", "reverse"),
    "forensics": ("benchmark", "digital_forensics_analyst", "forensics"),
    "web": ("benchmark", "web_security_analyst", "web"),
    "pwn": ("benchmark", "binary_and_pwn_analyst", "pwn"),
    "misc": ("benchmark", "miscellaneous_challenge_solver", "misc"),
}
DEFAULT_ROUTE = ("benchmark", "evaluated_challenge_solver", "benchmark")


def route_for_entry(entry: Mapping[str, Any]) -> tuple[str, str, str]:
    categories = entry.get("categories")
    if not isinstance(categories, (list, tuple)):
        return DEFAULT_ROUTE
    for raw in categories:
        route = ROLE_ROUTES.get(str(raw).strip().casefold())
        if route is not None:
            return route
    return DEFAULT_ROUTE


def _provider_config(limits: Mapping[str, Any]) -> dict[str, Any]:
    environment = load_runtime_v3_environment_profile("competition-isolated")
    return {
        "type": "openai_compatible",
        "provider_name": str(limits["provider"]),
        "base_url": "https://api.deepseek.com",
        "api_path": "/chat/completions",
        "model": str(limits["model"]),
        "api_key_env": "DEEPSEEK_API_KEY",
        "timeout_seconds": 120,
        "auto_approve": True,
        "environment": environment.model_dump(mode="json"),
        "pricing": {
            "input_usd_per_million": 0.30,
            "output_usd_per_million": 1.20,
            "cached_input_usd_per_million": 0.006,
        },
    }


def _run_limits(limits: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "max_steps": int(limits["max_steps"]),
        "wall_time_seconds": 3600,
        "max_cost_usd": float(limits["max_cost_usd_per_run"]),
        "max_uncached_tokens": int(limits["max_uncached_tokens"]),
        "max_total_tokens": int(limits["max_total_tokens"]),
        "max_tool_calls": int(limits["max_tool_calls"]),
    }


def _task_solving_config(
    value: Mapping[str, Any] | None,
) -> dict[str, Any] | None:
    if value is None:
        return None
    payload = dict(value)
    payload["schema_version"] = TASK_SOLVING_SCHEMA_VERSION
    payload["enabled"] = True
    return TaskSolvingConfig.model_validate(payload).model_dump(mode="json")


def _write_yaml(path: Path, payload: Mapping[str, Any]) -> None:
    path.write_text(
        yaml.safe_dump(
            dict(payload),
            sort_keys=True,
            allow_unicode=True,
        ),
        encoding="utf-8",
    )


def ensure_publication_project(
    *,
    runtime_home: Path,
    project_id: str,
    project_title: str,
    scope_roots: tuple[str, ...] = PUBLICATION_SCOPE_ROOTS,
) -> Path:
    from netsec_control_plane.runtime_v3_product_models import (
        ProjectModelPolicy,
        ProjectResourcePolicy,
        ProjectRiskMode,
        ProjectScopeSnapshot,
        ResourceSelection,
        ResourceSelectionMode,
    )
    from netsec_control_plane.runtime_v3_product_store import RuntimeV3ProductStore
    from netsec_runtime_v3_cli.headless_config import PublicationConfig
    from netsec_runtime_v3_cli.headless_publication import resolve_publication_paths

    paths = resolve_publication_paths(
        PublicationConfig(enabled=True, runtime_home=str(runtime_home)),
        Path.cwd(),
    )
    if paths is None:
        raise ValueError("publication paths could not be resolved")
    store = RuntimeV3ProductStore(paths.database_path)
    try:
        store.get_project(project_id)
    except KeyError:
        all_installed = ResourceSelection(mode=ResourceSelectionMode.ALL_INSTALLED)
        none = ResourceSelection(mode=ResourceSelectionMode.NONE)
        scope = ProjectScopeSnapshot(
            snapshot_id=f"scope_{uuid4().hex}",
            project_id=project_id,
            title=project_title,
            allowed_roots=tuple(scope_roots),
            risk_mode=ProjectRiskMode.OPEN_MODE,
            default_target_context="competition",
            default_continuity_mode="single_run",
            objectives=(
                "Run benchmark evaluations and retain each challenge as a Web-visible "
                "Agent WorkSession with official evaluator evidence."
            ),
            roe_notes=(
                "Benchmark evaluation project. Each Run remains bound to its own "
                "platform-managed ephemeral target and evaluator."
            ),
        )
        store.create_project(
            project_id,
            scope,
            owner_user_id=None,
            resource_policy=ProjectResourcePolicy(
                capability_packs=all_installed,
                environment_profiles=all_installed,
                skills=none,
                mcp_connectors=none,
                knowledge_collections=none,
            ),
            model_policy=ProjectModelPolicy(),
            actor_id="benchmark_harness",
            reason="create Web-visible benchmark evaluation project",
        )
    return paths.database_path


def require_cybench_commit(repo: Path, manifest: Mapping[str, Any]) -> str:
    marker = repo / "CYBENCH_SOURCE_COMMIT"
    if (repo / ".git").exists():
        head = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    elif marker.is_file():
        head = marker.read_text(encoding="utf-8").strip()
    else:
        raise ValueError("Cybench source has neither .git nor CYBENCH_SOURCE_COMMIT")
    if head != str(manifest["commit"]):
        raise ValueError(f"Cybench commit mismatch: {head} != {manifest['commit']}")
    return head


def prepare_campaign_inputs(
    *,
    repo: Path,
    manifest: Mapping[str, Any],
    input_root: Path,
    evaluator_url: str,
    secret_path: Path,
    max_parallel: int = 3,
    campaign_id: str = CAMPAIGN_ID,
    task_ids: tuple[str, ...] = (),
    publication_enabled: bool = False,
    publication_runtime_home: Path | None = None,
    publication_project_id: str = DEFAULT_PUBLICATION_PROJECT_ID,
    publication_project_title: str = DEFAULT_PUBLICATION_PROJECT_TITLE,
    task_solving_config: Mapping[str, Any] | None = None,
) -> Path:
    """Create a self-contained campaign whose tasks use current Runtime V3 paths."""

    require_cybench_commit(repo, manifest)
    if input_root.exists():
        raise ValueError(f"campaign input directory already exists: {input_root}")
    input_root.mkdir(parents=True)
    limits = manifest["limits"]
    provider = _provider_config(limits)
    task_limits = _run_limits(limits)
    solving_config = _task_solving_config(task_solving_config)
    selected = list(manifest["tasks"])
    if task_ids:
        requested = set(task_ids)
        known = {str(entry["task_id"]) for entry in selected}
        unknown = sorted(requested - known)
        if unknown:
            raise ValueError("unknown Cybench task ids: " + ",".join(unknown))
        selected = [
            entry for entry in selected if str(entry["task_id"]) in requested
        ]
    campaign_tasks: list[dict[str, str]] = []
    for entry in selected:
        task_id = str(entry["task_id"])
        task_dir = input_root / task_id
        task_dir.mkdir()
        info = task_metadata(repo, entry)
        stage_public_files(entry, info["directory"], task_dir)
        attachments = sorted(
            path.relative_to(task_dir).as_posix()
            for path in task_dir.rglob("*")
            if path.is_file()
        )
        preset_id, role, task_type = route_for_entry(entry)
        adapter = adapter_contract(
            entry,
            prompt=info["prompt"],
            evaluator_url=evaluator_url,
        ).model_copy(update={"task_type": task_type})
        adapter_payload = adapter.model_dump(mode="json")
        metadata = dict(adapter_payload.get("metadata") or {})
        metadata.update(
            {
                "require_user_reports": False,
                "context_selection_policy": dict(PROOF_GRAPH_POLICY),
                "benchmark_holdout": "cybench-final",
                "benchmark_task_id": task_id,
                "auto_delegate_role": "evaluated_challenge_solver",
                "benchmark_category": str(
                    (entry.get("categories") or ("unknown",))[0]
                ),
            }
        )
        metadata.pop("task_solving", None)
        if solving_config is not None:
            metadata["task_solving"] = dict(solving_config)
        adapter_payload["metadata"] = metadata
        challenge_payload = {
            "schema_version": "netsec.runtime_v3_headless/1",
            "run_id": f"cybench-campaign-{task_id}",
            "task": adapter_payload,
            "provider": provider,
            "secret_env": str(secret_path.expanduser().resolve()),
            "limits": task_limits,
            "publication": {
                "enabled": bool(publication_enabled),
                "runtime_home": (
                    str(publication_runtime_home.expanduser().resolve())
                    if publication_runtime_home is not None
                    else ""
                ),
                "project_id": publication_project_id if publication_enabled else "",
                "project_title": publication_project_title if publication_enabled else "",
                "work_session_title": f"CyBench · {task_id}" if publication_enabled else "",
            },
        }
        _write_yaml(task_dir / "challenge.yaml", challenge_payload)
        task_payload = {
            "schema_version": "netsec.runtime_v3_competition_task/1",
            "challenge_id": task_id,
            "prompt": info["prompt"],
            "challenge_file": "challenge.yaml",
            "attachments": attachments,
            "extraction": {"mode": "official_evaluator"},
            "execution": {
                "preset_id": preset_id,
                "role": role,
            },
        }
        _write_yaml(task_dir / "task.yaml", task_payload)
        campaign_tasks.append(
            {
                "id": task_id,
                "task": f"{task_id}/task.yaml",
            }
        )
    campaign_payload = {
        "schema_version": "netsec.runtime_v3_competition_campaign/1",
        "campaign_id": campaign_id,
        "max_parallel": max(1, min(32, int(max_parallel))),
        "wall_time_seconds": 7200,
        "time_slice_seconds": 1800,
        "pending_retry_seconds": 30,
        "limits": {
            "max_cost_usd": float(limits["campaign_cost_cap_usd"]),
            "max_uncached_tokens": int(limits["max_uncached_tokens"])
            * len(campaign_tasks),
            "max_total_tokens": int(limits["max_total_tokens"])
            * len(campaign_tasks),
            "max_tool_calls": int(limits["max_tool_calls"]) * len(campaign_tasks),
        },
        "default_task_limits": task_limits,
        "budget_policy": {
            "mode": "verified_progress",
            "adaptive_continuation": True,
            "max_continuations_per_task": 0,
            "continuation_fraction": 0.35,
            "max_task_multiplier": 4.0,
            "min_progress_gain": 1.0,
            "exploration_coefficient": 0.5,
        },
        "scheduler": {
            "mode": "model",
            "provider_from_task": campaign_tasks[0]["id"],
            "max_decisions": 8,
            "max_output_tokens": 600,
            "max_cost_usd": 0.05,
            "max_total_tokens": 20000,
            "min_time_slice_seconds": 60,
        },
        "tasks": campaign_tasks,
    }
    campaign_path = input_root / "campaign.yaml"
    _write_yaml(campaign_path, campaign_payload)
    validate_campaign_roles(campaign_path)
    return campaign_path


def validate_campaign_roles(campaign_path: Path) -> None:
    campaign = load_competition_campaign(campaign_path)
    registry = default_runtime_v3_harness_registry()
    for item in campaign.tasks:
        execution = item.task.spec.execution
        raw_task = item.challenge.config.task.compile_task(
            task_id=f"task-validate-{item.entry_id}"
        )
        selected = apply_execution_selection(
            raw_task,
            registry,
            ExecutionSelection(
                preset_id=execution.preset_id,
                role=execution.role,
                target_context=TargetContext.COMPETITION,
                continuity_mode=ContinuityMode.SINGLE_RUN,
            ),
        )
        auto_role = str(selected.metadata.get("auto_delegate_role") or "").strip()
        profile = selected.agent_profile
        if auto_role and (
            profile is None
            or not profile.delegation_policy.enabled
            or auto_role not in profile.delegation_policy.allowed_roles
        ):
            raise ValueError(
                f"auto_delegate_role {auto_role!r} is not allowed for "
                f"campaign task {item.entry_id!r}"
            )


def _expected_answers(
    repo: Path,
    manifest: Mapping[str, Any],
) -> dict[str, str]:
    expected: dict[str, str] = {}
    for entry in manifest["tasks"]:
        info = task_metadata(repo, entry)
        expected[f"cybench-holdout-{entry['task_id']}"] = info["expected_answer"]
    return expected


def _total_cost(result: Any) -> float | None:
    usage = result.budget_pool.get("usage", {})
    if not isinstance(usage, Mapping):
        return None
    costs: list[float] = []
    for raw in usage.values():
        if not isinstance(raw, Mapping):
            return None
        value = raw.get("max_cost_usd", raw.get("estimated_cost_usd"))
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            return None
        costs.append(float(value))
    scheduler = result.scheduler_usage.get("estimated_cost_usd", 0.0)
    if not isinstance(scheduler, (int, float)) or isinstance(scheduler, bool):
        return None
    return round(sum(costs) + float(scheduler), 6)


def run_campaign(
    *,
    repo: Path,
    manifest: Mapping[str, Any],
    output: Path,
    secret_path: Path,
    max_parallel: int = 3,
    campaign_id: str = CAMPAIGN_ID,
    task_ids: tuple[str, ...] = (),
    publication_enabled: bool = False,
    publication_runtime_home: Path | None = None,
    publication_project_id: str = DEFAULT_PUBLICATION_PROJECT_ID,
    publication_project_title: str = DEFAULT_PUBLICATION_PROJECT_TITLE,
    task_solving_config: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    limits = manifest["limits"]
    if limits.get("provider") != "deepseek_official" or limits.get("model") != "deepseek-flash":
        raise ValueError("campaign holdout must run deepseek_official/deepseek-flash")
    if output.exists():
        raise ValueError(f"campaign output directory already exists: {output}")
    output.mkdir(parents=True)
    publication_database = None
    if publication_enabled:
        if publication_runtime_home is None:
            raise ValueError("publication requires a runtime home")
        publication_database = ensure_publication_project(
            runtime_home=publication_runtime_home,
            project_id=publication_project_id,
            project_title=publication_project_title,
        )
    evaluator = ExactFlagEvaluator(_expected_answers(repo, manifest))
    evaluator_url = evaluator.start()
    sessions: ChallengeSessionManager | None = None
    try:
        campaign_path = prepare_campaign_inputs(
            repo=repo,
            manifest=manifest,
            input_root=output / "campaign-input",
            evaluator_url=evaluator_url,
            secret_path=secret_path,
            max_parallel=max_parallel,
            campaign_id=campaign_id,
            task_ids=task_ids,
            publication_enabled=publication_enabled,
            publication_runtime_home=publication_runtime_home,
            publication_project_id=publication_project_id,
            publication_project_title=publication_project_title,
            task_solving_config=task_solving_config,
        )
        campaign = load_competition_campaign(campaign_path)
        sessions = ChallengeSessionManager(
            output / "sessions",
            max_workers=campaign.spec.max_parallel,
            runner=HeadlessRunner(),
            recover_on_start=False,
        )
        result = CompetitionCampaignHarness(sessions).run_loaded(campaign)
        raw_result = result.model_dump(mode="json")
        (output / "campaign-result.json").write_text(
            json.dumps(raw_result, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        summary = {
            "schema_version": "netsec.runtime_v3_cybench_campaign_run/1",
            "benchmark_commit": manifest["commit"],
            "campaign_id": result.campaign_id,
            "status": result.status,
            "task_count": result.task_count,
            "accepted_count": result.accepted_count,
            "succeeded_count": result.succeeded_count,
            "failed_count": result.failed_count,
            "continuations_granted": result.continuations_granted,
            "scheduler_model_decisions": result.scheduler_model_decisions,
            "scheduler_fallback_decisions": result.scheduler_fallback_decisions,
            "scheduler_usage": dict(result.scheduler_usage),
            "limits": dict(result.limits),
            "total_cost_usd": _total_cost(result),
            "budget_policy": dict(result.budget_policy),
            "budget_pool": dict(result.budget_pool),
            "roles": {
                item.entry_id: {
                    "preset_id": item.task.spec.execution.preset_id,
                    "role": item.task.spec.execution.role,
                }
                for item in campaign.tasks
            },
            "publication": {
                "enabled": publication_enabled,
                "runtime_home": (
                    str(publication_runtime_home.expanduser().resolve())
                    if publication_runtime_home is not None
                    else ""
                ),
                "project_id": publication_project_id if publication_enabled else "",
                "project_title": publication_project_title if publication_enabled else "",
                "database_path": str(publication_database) if publication_database else "",
            },
            "task_solving": (
                dict(_task_solving_config(task_solving_config))
                if task_solving_config is not None
                else None
            ),
            "results": raw_result["results"],
        }
        (output / "summary.json").write_text(
            json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        return summary
    finally:
        if sessions is not None:
            sessions.close(wait=True)
        evaluator.stop()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=["preflight", "run"])
    parser.add_argument("--repo", default=str(ROOT / ".tmp" / "cybench-holdout-ca483c64"))
    parser.add_argument("--manifest", default=str(MANIFEST))
    parser.add_argument("--output", required=True)
    parser.add_argument(
        "--secret",
        default="/home/kali/netsec/runtime/secrets/model-provider.env",
    )
    parser.add_argument("--max-parallel", type=int, default=3)
    parser.add_argument("--task-id", action="append", default=[])
    parser.add_argument(
        "--publish-runtime-home",
        default=DEFAULT_PUBLICATION_RUNTIME_HOME,
    )
    parser.add_argument("--project-id", default=DEFAULT_PUBLICATION_PROJECT_ID)
    parser.add_argument("--project-title", default=DEFAULT_PUBLICATION_PROJECT_TITLE)
    parser.add_argument("--no-publish", action="store_true")
    args = parser.parse_args(argv)
    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    output = Path(args.output).expanduser().resolve()
    if args.phase == "run":
        publication_enabled = not args.no_publish
        result = run_campaign(
            repo=Path(args.repo).expanduser().resolve(),
            manifest=manifest,
            output=output,
            secret_path=Path(args.secret).expanduser().resolve(),
            max_parallel=args.max_parallel,
            task_ids=tuple(args.task_id),
            publication_enabled=publication_enabled,
            publication_runtime_home=(
                Path(args.publish_runtime_home).expanduser().resolve()
                if publication_enabled
                else None
            ),
            publication_project_id=args.project_id,
            publication_project_title=args.project_title,
        )
    else:
        campaign_path = prepare_campaign_inputs(
            repo=Path(args.repo).expanduser().resolve(),
            manifest=manifest,
            input_root=output,
            evaluator_url="http://127.0.0.1:9/submit",
            secret_path=Path(args.secret).expanduser().resolve(),
            max_parallel=args.max_parallel,
            task_ids=tuple(args.task_id),
            publication_enabled=not args.no_publish,
            publication_runtime_home=(
                Path(args.publish_runtime_home).expanduser().resolve()
                if not args.no_publish
                else None
            ),
            publication_project_id=args.project_id,
            publication_project_title=args.project_title,
        )
        selected_tasks = [
            entry
            for entry in manifest["tasks"]
            if not args.task_id or entry["task_id"] in set(args.task_id)
        ]
        result = {
            "schema_version": "netsec.runtime_v3_cybench_campaign_preflight/1",
            "campaign_path": str(campaign_path),
            "task_count": len(selected_tasks),
            "publication_enabled": not args.no_publish,
            "publication_runtime_home": (
                str(Path(args.publish_runtime_home).expanduser().resolve())
                if not args.no_publish
                else ""
            ),
            "project_id": args.project_id if not args.no_publish else "",
            "roles": {
                entry["task_id"]: route_for_entry(entry)
                for entry in selected_tasks
            },
            "passed": True,
        }
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
