from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Protocol
from urllib.parse import quote

from .worker_pool_runner import JsonHttpClient, UrlLibJsonHttpClient

PreflightStatus = Literal["ok", "warn", "blocked"]

#: The codes this module publishes into a check's `summary`/`remediation`.  The console owns
#: their words (`apps/web/src/features/settings/settings-action-codes.ts`), and
#: `apps/web/scripts/check-settings-actions.mjs` holds the two ends together.
PREFLIGHT_SERVICE_CODES: tuple[str, ...] = (
    "preflight_source_assets_present",
    "preflight_source_assets_missing",
    "preflight_python_runner_present",
    "preflight_python_runner_missing",
    "preflight_user_service_installed",
    "preflight_user_service_missing",
    "preflight_service_env_present",
    "preflight_service_env_missing",
    "preflight_agent_worker_service_installed",
    "preflight_agent_worker_service_missing",
    "preflight_agent_worker_env_present",
    "preflight_agent_worker_env_missing",
    "preflight_control_plane_reachable",
    "preflight_control_plane_unreachable",
    "preflight_worker_pool_reachable",
    "preflight_worker_pool_unreachable",
    "preflight_agent_context_ok",
    "preflight_agent_context_unreachable",
    "preflight_agent_context_incomplete",
    "preflight_worker_pool_desired_state",
    "preflight_runners_online",
    "preflight_runners_unreachable",
    "preflight_systemd_status_failed",
    "preflight_systemd_unit_state",
    "preflight_transfer_repo_to_kali",
    "preflight_run_bootstrap",
    "preflight_install_worker_service",
    "preflight_rerun_worker_service",
    "preflight_install_agent_worker_service",
    "preflight_rerun_agent_worker_service",
    "preflight_start_control_plane",
    "preflight_create_engagement",
    "preflight_rebuild_agent_context",
    "preflight_enable_worker_pool",
    "preflight_start_worker_service",
    "preflight_manage_worker_service",
)


class ServiceStatusProvider(Protocol):
    def __call__(self, unit_name: str) -> dict[str, Any]:
        ...


@dataclass(frozen=True)
class WorkerPoolServicePreflightConfig:
    engagement_id: str
    control_plane_url: str = "http://127.0.0.1:8000"
    repo_root: Path = field(default_factory=lambda: Path.cwd())
    home_dir: Path = field(default_factory=Path.home)
    python_bin: Path | None = None
    stale_after_seconds: int = 120
    require_online_runner: bool = False
    check_systemd: bool = True


@dataclass(frozen=True)
class WorkerPoolServicePreflightCheck:
    check_id: str
    status: PreflightStatus
    summary: str
    remediation: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "check_id": self.check_id,
            "status": self.status,
            "summary": self.summary,
            "remediation": self.remediation,
            "metadata": self.metadata,
        }


@dataclass(frozen=True)
class WorkerPoolServicePreflightSummary:
    engagement_id: str
    control_plane_url: str
    overall_status: PreflightStatus
    ready_for_service_start: bool
    ready_for_background_execution: bool
    checks: tuple[WorkerPoolServicePreflightCheck, ...]
    metrics: dict[str, int | bool | str]

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "netsec.worker_pool_service_preflight/1",
            "engagement_id": self.engagement_id,
            "control_plane_url": self.control_plane_url,
            "overall_status": self.overall_status,
            "ready_for_service_start": self.ready_for_service_start,
            "ready_for_background_execution": self.ready_for_background_execution,
            "checks": [check.as_dict() for check in self.checks],
            "metrics": self.metrics,
        }


def run_worker_pool_service_preflight(
    config: WorkerPoolServicePreflightConfig,
    *,
    client: JsonHttpClient | None = None,
    service_status_provider: ServiceStatusProvider | None = None,
) -> WorkerPoolServicePreflightSummary:
    if not config.engagement_id.strip():
        raise ValueError("engagement_id is required")
    repo_root = config.repo_root.expanduser().resolve()
    home_dir = config.home_dir.expanduser().resolve()
    python_bin = (config.python_bin or repo_root / ".venv" / "bin" / "python").expanduser()
    http = client or UrlLibJsonHttpClient(config.control_plane_url)
    checks: list[WorkerPoolServicePreflightCheck] = []

    source_paths = {
        "repo_root": repo_root,
        "pyproject": repo_root / "pyproject.toml",
        "service_template": repo_root / "deploy" / "systemd" / "netsec-v2-worker-pool@.service",
        "service_wrapper": repo_root / "deploy" / "scripts" / "kali" / "run-worker-pool-service.sh",
        "service_installer": repo_root / "deploy" / "scripts" / "kali" / "install-worker-pool-user-service.sh",
        "agent_worker_template": repo_root / "deploy" / "systemd" / "netsec-v2-agent-worker@.service",
        "agent_worker_wrapper": repo_root / "deploy" / "scripts" / "kali" / "run-agent-worker-service.sh",
        "agent_worker_installer": repo_root / "deploy" / "scripts" / "kali" / "install-agent-worker-user-service.sh",
    }
    missing_sources = tuple(name for name, path in source_paths.items() if not path.exists())
    checks.append(
        WorkerPoolServicePreflightCheck(
            check_id="source_assets",
            status="ok" if not missing_sources else "blocked",
            summary=(
                "preflight_source_assets_present"
                if not missing_sources
                else f"preflight_source_assets_missing:{', '.join(missing_sources)}"
            ),
            remediation="preflight_transfer_repo_to_kali",
            metadata={name: str(path) for name, path in source_paths.items()},
        )
    )
    checks.append(
        WorkerPoolServicePreflightCheck(
            check_id="python_venv",
            status="ok" if python_bin.exists() else "blocked",
            summary=(f"preflight_python_runner_present:{python_bin}" if python_bin.exists() else f"preflight_python_runner_missing:{python_bin}"),
            remediation="preflight_run_bootstrap",
            metadata={"python_bin": str(python_bin)},
        )
    )

    installed_service = home_dir / ".config" / "systemd" / "user" / "netsec-v2-worker-pool@.service"
    env_file = home_dir / ".config" / "netsec-agent" / "v2-worker-pool" / f"{config.engagement_id}.env"
    installed_agent_worker = home_dir / ".config" / "systemd" / "user" / "netsec-v2-agent-worker@.service"
    agent_worker_env_file = home_dir / ".config" / "netsec-agent" / "v2-agent-worker" / f"{config.engagement_id}.env"
    checks.append(
        WorkerPoolServicePreflightCheck(
            check_id="user_service_installed",
            status="ok" if installed_service.exists() else "warn",
            summary=(
                f"preflight_user_service_installed:{installed_service}"
                if installed_service.exists()
                else f"preflight_user_service_missing:{installed_service}"
            ),
            remediation="preflight_install_worker_service",
            metadata={"service_path": str(installed_service)},
        )
    )
    checks.append(
        WorkerPoolServicePreflightCheck(
            check_id="service_environment",
            status="ok" if env_file.exists() else "warn",
            summary=(
                f"preflight_service_env_present:{env_file}"
                if env_file.exists()
                else f"preflight_service_env_missing:{env_file}"
            ),
            remediation="preflight_rerun_worker_service",
            metadata={"env_file": str(env_file)},
        )
    )
    checks.append(
        WorkerPoolServicePreflightCheck(
            check_id="agent_worker_service_installed",
            status="ok" if installed_agent_worker.exists() else "warn",
            summary=(
                f"preflight_agent_worker_service_installed:{installed_agent_worker}"
                if installed_agent_worker.exists()
                else f"preflight_agent_worker_service_missing:{installed_agent_worker}"
            ),
            remediation="preflight_install_agent_worker_service",
            metadata={"service_path": str(installed_agent_worker)},
        )
    )
    checks.append(
        WorkerPoolServicePreflightCheck(
            check_id="agent_worker_environment",
            status="ok" if agent_worker_env_file.exists() else "warn",
            summary=(
                f"preflight_agent_worker_env_present:{agent_worker_env_file}"
                if agent_worker_env_file.exists()
                else f"preflight_agent_worker_env_missing:{agent_worker_env_file}"
            ),
            remediation="preflight_rerun_agent_worker_service",
            metadata={"env_file": str(agent_worker_env_file)},
        )
    )

    health = _safe_get_json(http, "/health")
    checks.append(
        WorkerPoolServicePreflightCheck(
            check_id="control_plane_health",
            status="ok" if health.ok else "blocked",
            summary=(
                f"preflight_control_plane_reachable:{config.control_plane_url}"
                if health.ok
                else f"preflight_control_plane_unreachable:{health.error}"
            ),
            remediation="preflight_start_control_plane",
            metadata={"response": health.data if health.ok else {}, "error": health.error},
        )
    )

    engagement = quote(config.engagement_id, safe="")
    worker_pool = _safe_get_json(http, f"/engagements/{engagement}/agent-runtime/worker-pool")
    runners = _safe_get_json(
        http,
        f"/engagements/{engagement}/agent-runtime/worker-pool/runners?stale_after_seconds={config.stale_after_seconds}",
    )
    checks.append(
        WorkerPoolServicePreflightCheck(
            check_id="engagement_worker_pool",
            status="ok" if worker_pool.ok else "blocked",
            summary=(
                f"preflight_worker_pool_reachable:{worker_pool.data.get('desired_state')}"
                if worker_pool.ok
                else f"preflight_worker_pool_unreachable:{worker_pool.error}"
            ),
            remediation="preflight_create_engagement",
            metadata={"response": worker_pool.data if worker_pool.ok else {}, "error": worker_pool.error},
        )
    )
    agent_context = _safe_get_json(http, f"/engagements/{engagement}/agent-context/preflight")
    agent_context_checks = _agent_context_preflight_checks(agent_context.data) if agent_context.ok else {}
    agent_context_ready = bool(agent_context_checks.get("ready"))
    checks.append(
        WorkerPoolServicePreflightCheck(
            check_id="agent_context_plan",
            status="ok" if agent_context.ok and agent_context_ready else ("blocked" if not agent_context.ok else "warn"),
            summary=(
                "preflight_agent_context_ok"
                if agent_context.ok and agent_context_ready
                else (
                    f"preflight_agent_context_unreachable:{agent_context.error}"
                    if not agent_context.ok
                    else "preflight_agent_context_incomplete"
                )
            ),
            remediation=(
                "preflight_rebuild_agent_context"
            ),
            metadata={
                "response_checks": agent_context_checks,
                "error": agent_context.error,
            },
        )
    )
    desired_state = str(worker_pool.data.get("desired_state") or "unknown") if worker_pool.ok else "unknown"
    checks.append(
        WorkerPoolServicePreflightCheck(
            check_id="worker_pool_policy_state",
            status="ok" if desired_state == "running" else ("warn" if worker_pool.ok else "blocked"),
            summary=f"preflight_worker_pool_desired_state:{desired_state}",
            remediation="preflight_enable_worker_pool",
            metadata={"desired_state": desired_state},
        )
    )

    runner_metrics = runners.data.get("metrics", {}) if runners.ok and isinstance(runners.data, dict) else {}
    online_count = int(runner_metrics.get("online_runner_count") or 0)
    runner_count = int(runner_metrics.get("runner_count") or 0)
    runner_status: PreflightStatus = "ok" if online_count else ("blocked" if config.require_online_runner else "warn")
    checks.append(
        WorkerPoolServicePreflightCheck(
            check_id="runner_heartbeat",
            status=runner_status if runners.ok else "warn",
            summary=(
                f"preflight_runners_online:{online_count}/{runner_count}"
                if runners.ok
                else f"preflight_runners_unreachable:{runners.error}"
            ),
            remediation="preflight_start_worker_service",
            metadata={"response": runners.data if runners.ok else {}, "error": runners.error},
        )
    )

    if config.check_systemd:
        unit_name = f"netsec-v2-worker-pool@{config.engagement_id}.service"
        provider = service_status_provider or _systemd_user_status
        service_status = _safe_service_status(provider, unit_name)
        checks.append(
            WorkerPoolServicePreflightCheck(
                check_id="systemd_user_service",
                status=(
                    "ok"
                    if service_status.get("active") is True
                    else ("warn" if service_status.get("available") is True else "warn")
                ),
                summary=str(service_status.get("summary") or "systemd user service status is unavailable."),
                remediation="preflight_manage_worker_service",
                metadata=service_status,
            )
        )

    blocked = tuple(check for check in checks if check.status == "blocked")
    warned = tuple(check for check in checks if check.status == "warn")
    overall: PreflightStatus = "blocked" if blocked else ("warn" if warned else "ok")
    ready_for_service_start = not blocked and installed_service.exists() and env_file.exists()
    ready_for_background_execution = (
        ready_for_service_start
        and installed_agent_worker.exists()
        and agent_worker_env_file.exists()
        and desired_state == "running"
        and online_count > 0
    )
    return WorkerPoolServicePreflightSummary(
        engagement_id=config.engagement_id,
        control_plane_url=config.control_plane_url.rstrip("/"),
        overall_status=overall,
        ready_for_service_start=ready_for_service_start,
        ready_for_background_execution=ready_for_background_execution,
        checks=tuple(checks),
        metrics={
            "check_count": len(checks),
            "blocked_count": len(blocked),
            "warning_count": len(warned),
            "source_assets_missing_count": len(missing_sources),
            "service_installed": installed_service.exists(),
            "env_file_present": env_file.exists(),
            "agent_worker_service_installed": installed_agent_worker.exists(),
            "agent_worker_env_file_present": agent_worker_env_file.exists(),
            "control_plane_reachable": health.ok,
            "agent_context_plan_ready": agent_context_ready,
            "worker_pool_desired_state": desired_state,
            "runner_count": runner_count,
            "online_runner_count": online_count,
            "require_online_runner": config.require_online_runner,
        },
    )


def _agent_context_preflight_checks(payload: dict[str, Any]) -> dict[str, Any]:
    context_plan = payload.get("context_plan") if isinstance(payload.get("context_plan"), dict) else {}
    runtime_context = payload.get("runtime_context") if isinstance(payload.get("runtime_context"), dict) else {}
    tool_catalog = payload.get("tool_catalog") if isinstance(payload.get("tool_catalog"), dict) else {}
    tool_preflight = context_plan.get("tool_preflight") if isinstance(context_plan.get("tool_preflight"), dict) else {}
    llm_contract = context_plan.get("llm_contract") if isinstance(context_plan.get("llm_contract"), dict) else {}
    retrieval_lanes = context_plan.get("retrieval_lanes") if isinstance(context_plan.get("retrieval_lanes"), list) else []
    sections = (
        runtime_context.get("context_window", {}).get("sections", [])
        if isinstance(runtime_context.get("context_window"), dict)
        else []
    )
    callable_tools = tool_catalog.get("callable_tools") if isinstance(tool_catalog.get("callable_tools"), list) else []
    bootstrap_tools = tool_catalog.get("bootstrap_tools") if isinstance(tool_catalog.get("bootstrap_tools"), list) else []
    ready = bool(
        context_plan
        and runtime_context
        and tool_catalog
        and tool_preflight
        and llm_contract
        and retrieval_lanes
        and sections
        and bootstrap_tools
    )
    return {
        "ready": ready,
        "agent_role": payload.get("agent_role", ""),
        "current_phase": payload.get("current_phase", ""),
        "context_fingerprint_present": bool(payload.get("context_fingerprint")),
        "retrieval_lane_count": len(retrieval_lanes),
        "context_section_count": len(sections),
        "bootstrap_tool_count": len(bootstrap_tools),
        "callable_tool_count": len(callable_tools),
        "missing_required_tool_count": len(tool_preflight.get("missing_required_tool_ids") or ()),
        "gated_tool_count": len(tool_preflight.get("gated_tool_ids") or ()),
    }


@dataclass(frozen=True)
class _HttpResult:
    ok: bool
    data: dict[str, Any]
    error: str = ""


def _safe_get_json(client: JsonHttpClient, path: str) -> _HttpResult:
    try:
        payload = client.get_json(path)
    except Exception as exc:
        return _HttpResult(ok=False, data={}, error=str(exc))
    if not isinstance(payload, dict):
        return _HttpResult(ok=False, data={}, error="response was not a JSON object")
    return _HttpResult(ok=True, data=payload)


def _safe_service_status(provider: ServiceStatusProvider, unit_name: str) -> dict[str, Any]:
    try:
        return provider(unit_name)
    except Exception as exc:
        return {
            "available": False,
            "active": False,
            "unit": unit_name,
            "summary": f"preflight_systemd_status_failed:{exc}",
            "error": str(exc),
        }


def _systemd_user_status(unit_name: str) -> dict[str, Any]:
    systemctl = os.environ.get("SYSTEMCTL", "systemctl")
    probe = subprocess.run(
        [systemctl, "--user", "is-active", unit_name],
        capture_output=True,
        text=True,
        check=False,
        stdin=subprocess.DEVNULL,
    )
    state = (probe.stdout or probe.stderr or "").strip() or f"exit-{probe.returncode}"
    return {
        "available": probe.returncode in {0, 3},
        "active": probe.returncode == 0,
        "unit": unit_name,
        "state": state,
        "summary": f"preflight_systemd_unit_state:{unit_name}|{state}",
        "returncode": probe.returncode,
    }
