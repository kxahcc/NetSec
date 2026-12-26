"""Initialization and cross-platform diagnostics for Runtime V3 installations."""

from __future__ import annotations

import importlib
import importlib.util
import os
import platform
import shutil
import stat
import subprocess
import sys
from typing import Any

import yaml

from agent.runtime import build_domain_pack_registry
from netsec_execution_service import (
    EnvironmentProfileStore,
    build_environment_readiness,
    create_browser_driver,
    create_process_runner,
    process_provider_kind,
    remote_python_runtime_binary,
    workspace_runtime_is_local,
)
from netsec_runtime_v3_contracts import TaskSpec

from .runtime_home import RuntimeHome


DOCTOR_SCHEMA_VERSION = "netsec.runtime_v3_doctor/1"


def _doctor_check(
    check_id: str,
    *,
    status: str,
    required: bool,
    summary: str,
    detail: str = "",
    repair_hint: str = "",
) -> dict[str, Any]:
    return {
        "check_id": check_id,
        "status": status,
        "required": bool(required),
        "summary": summary,
        "detail": detail,
        "repair_hint": repair_hint,
    }


def environment_profile_store(home: RuntimeHome) -> EnvironmentProfileStore:
    """Build the profile store for one runtime home without global cwd dependence."""

    return EnvironmentProfileStore(
        home.environment_profiles_path,
        base_profiles_path=(
            home.project_root
            / "configs"
            / "runtime-v3"
            / "environment-profiles.yaml"
        ),
    )


def capability_preflight_for_environment(
    home: RuntimeHome,
    environment: Any,
) -> tuple[Any, ...]:
    """Run installed capability preflight through the same registry as a Run."""

    workspace = (home.workspaces_dir / "_catalog").resolve()
    workspace.mkdir(parents=True, exist_ok=True)
    runner = create_process_runner(environment, workspace=workspace)
    browser_driver = create_browser_driver(
        environment,
        process_runner=runner,
    )
    raw_allowed = environment.limits.get("allowed_packs")
    configured_allowed = (
        tuple(str(item) for item in raw_allowed if str(item).strip())
        if isinstance(raw_allowed, (list, tuple))
        else None
    )
    skill_search_handler = None
    try:
        from netsec_control_plane.runtime_v3_skill_registry import (
            RuntimeV3SkillRegistryAdapter,
        )
        from netsec_skill_service import SkillRegistry

        skill_search_handler = RuntimeV3SkillRegistryAdapter(
            SkillRegistry()
        ).agent_handler()
    except Exception:  # noqa: BLE001 - Skill search is an optional installed service
        skill_search_handler = None
    external_tools: tuple[Any, ...] = ()
    try:
        from netsec_control_plane.runtime_v3_external_tools import (
            ExternalCliToolStore,
        )

        external_tools = tuple(
            ExternalCliToolStore(home.external_tools_path).enabled_tools()
        )
    except Exception:  # noqa: BLE001 - operator CLI tools are optional
        external_tools = ()
    registry = build_domain_pack_registry(
        workspace=workspace,
        process_runner=runner,
        process_provider=process_provider_kind(environment),
        browser_driver=browser_driver,
        external_tools=external_tools,
        skill_search_handler=skill_search_handler,
        workspace_runtime_local=workspace_runtime_is_local(environment),
        remote_python_binary=remote_python_runtime_binary(environment),
    )
    try:
        installed_packs = set(registry.installed_pack_ids)
        selected_packs = (
            tuple(item for item in configured_allowed if item in installed_packs)
            if configured_allowed is not None
            else tuple(registry.installed_pack_ids)
        )
        task = TaskSpec(
            task_id="cli-environment-preflight",
            objective="Resolve installed Runtime V3 capability availability.",
            task_type="general",
            capability_packs=selected_packs,
        )
        return tuple(registry.preflight(task, environment))
    finally:
        registry.cleanup_runtime()
        if browser_driver is not None:
            browser_driver.close_all()


def check_environment_profile(
    home: RuntimeHome,
    profile_id: str,
    *,
    probe: bool = False,
) -> dict[str, Any]:
    store = environment_profile_store(home)
    environment = store.get_profile(profile_id)
    preflight = capability_preflight_for_environment(home, environment)
    readiness = build_environment_readiness(
        profile_id=profile_id,
        environment=environment,
        preflight_items=preflight,
        probe=probe,
    )
    return readiness.model_dump(mode="json")


def initialize_runtime_home(home: RuntimeHome) -> dict[str, Any]:
    """Create the durable runtime layout and minimal versioned overlays."""

    return home.initialize()


def _python_check() -> dict[str, Any]:
    version = platform.python_version()
    supported = sys.version_info >= (3, 13)
    return _doctor_check(
        "python",
        status="ok" if supported else "blocked",
        required=True,
        summary=f"Python {version}",
        detail="Runtime V3 requires Python 3.13 or newer.",
        repair_hint="" if supported else "install Python 3.13+ and recreate the virtual environment",
    )


def _dependency_check() -> dict[str, Any]:
    missing = [
        name
        for name in ("pydantic", "yaml")
        if importlib.util.find_spec(name) is None
    ]
    return _doctor_check(
        "core_dependencies",
        status="blocked" if missing else "ok",
        required=True,
        summary=("Core Python dependencies are installed" if not missing else "Core dependencies are missing"),
        detail=("missing: " + ", ".join(missing)) if missing else "pydantic and PyYAML are importable",
        repair_hint=("python -m pip install -e ." if missing else ""),
    )


def _home_check(home: RuntimeHome) -> dict[str, Any]:
    try:
        manifest = home.load_manifest()
    except ValueError as exc:
        return _doctor_check(
            "runtime_home",
            status="blocked",
            required=True,
            summary="Runtime home manifest is invalid",
            detail=str(exc),
            repair_hint="fix or remove the manifest only after preserving durable runtime data, then run netsec init",
        )
    if manifest is None:
        return _doctor_check(
            "runtime_home",
            status="warning",
            required=True,
            summary="Runtime home has not been initialized",
            detail=str(home.root),
            repair_hint=f"netsec init --home {home.root}",
        )
    missing = [name for name, path in home.directories().items() if not path.exists()]
    writable = os.access(home.root, os.W_OK)
    status = "ok" if not missing and writable else "warning" if writable else "blocked"
    return _doctor_check(
        "runtime_home",
        status=status,
        required=True,
        summary="Runtime home layout is usable" if status == "ok" else "Runtime home needs attention",
        detail=f"profile={manifest.get('path_profile')}; missing={','.join(missing) or 'none'}",
        repair_hint="" if status == "ok" else f"netsec init --home {home.root}",
    )


def _secrets_permission_check(home: RuntimeHome) -> dict[str, Any]:
    if os.name != "posix" or not home.secrets_dir.exists():
        return _doctor_check(
            "secret_permissions",
            status="ok" if home.secrets_dir.exists() else "warning",
            required=False,
            summary=(
                "Secret directory exists; POSIX mode bits are not applicable on this platform"
                if home.secrets_dir.exists()
                else "Secret directory has not been initialized"
            ),
            detail=str(home.secrets_dir),
            repair_hint="" if home.secrets_dir.exists() else f"netsec init --home {home.root}",
        )
    mode = stat.S_IMODE(home.secrets_dir.stat().st_mode)
    secure = (mode & 0o077) == 0
    return _doctor_check(
        "secret_permissions",
        status="ok" if secure else "warning",
        required=False,
        summary="Secret directory is private" if secure else "Secret directory is accessible to other users",
        detail=f"mode={mode:o} path={home.secrets_dir}",
        repair_hint="" if secure else f"chmod 700 {home.secrets_dir}",
    )


def _profile_catalog_check(home: RuntimeHome) -> dict[str, Any]:
    try:
        profiles = environment_profile_store(home).list_profiles()
    except Exception as exc:  # noqa: BLE001 - doctor returns structured details
        return _doctor_check(
            "environment_profiles",
            status="blocked",
            required=True,
            summary="Execution environment profiles could not be loaded",
            detail=f"{type(exc).__name__}: {exc}",
            repair_hint="fix the profile YAML or remove only the invalid operator override",
        )
    return _doctor_check(
        "environment_profiles",
        status="ok" if profiles else "warning",
        required=True,
        summary=f"{len(profiles)} execution environment profile(s) loaded",
        detail=", ".join(item.profile_id for item in profiles),
        repair_hint="" if profiles else f"netsec init --home {home.root}",
    )


def _control_plane_check(home: RuntimeHome) -> dict[str, Any]:
    try:
        importlib.import_module("netsec_control_plane.server")
    except Exception as exc:  # noqa: BLE001 - optional product layer
        return _doctor_check(
            "control_plane",
            status="warning",
            required=False,
            summary="Control-plane Python dependencies are not available",
            detail=f"{type(exc).__name__}: {exc}",
            repair_hint="python -m pip install -e '.[control-plane]'",
        )
    web_index = home.project_root / "apps" / "web" / "dist" / "index.html"
    if not web_index.is_file():
        return _doctor_check(
            "control_plane",
            status="warning",
            required=False,
            summary="Control plane is importable but the Web console has not been built",
            detail=str(web_index),
            repair_hint="npm --prefix apps/web ci && npm --prefix apps/web run build",
        )
    return _doctor_check(
        "control_plane",
        status="ok",
        required=False,
        summary="Control plane and built Web console are available",
        detail=str(web_index),
    )


def _ssh_check(probe: bool) -> dict[str, Any]:
    executable = shutil.which("ssh")
    if executable is None:
        return _doctor_check(
            "ssh_client",
            status="warning",
            required=False,
            summary="SSH client is not installed",
            detail="Local and Docker environments still work; SSH VM profiles require an SSH client.",
            repair_hint="install the OpenSSH client for this operating system",
        )
    if not probe:
        return _doctor_check(
            "ssh_client",
            status="ok",
            required=False,
            summary="SSH client discovered",
            detail=executable,
        )
    completed = subprocess.run(
        [executable, "-V"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    return _doctor_check(
        "ssh_client",
        status="ok" if completed.returncode == 0 else "warning",
        required=False,
        summary="SSH client responds" if completed.returncode == 0 else "SSH client probe failed",
        detail=str(completed.stderr or completed.stdout or executable).strip()[:800],
    )


def _docker_check(probe: bool) -> dict[str, Any]:
    executable = shutil.which("docker")
    if executable is None:
        return _doctor_check(
            "docker",
            status="warning",
            required=False,
            summary="Docker CLI is not installed",
            detail="Local and SSH environments still work; container profiles require Docker.",
            repair_hint="install Docker Desktop/Engine and verify `docker info`",
        )
    if not probe:
        return _doctor_check(
            "docker",
            status="ok",
            required=False,
            summary="Docker CLI discovered; daemon was not probed",
            detail=executable,
            repair_hint="run netsec doctor --probe to verify the daemon",
        )
    try:
        completed = subprocess.run(
            [executable, "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        completed = None
        detail = f"{type(exc).__name__}: {exc}"
    else:
        detail = str(completed.stdout or completed.stderr or "").strip()[:800]
    healthy = completed is not None and completed.returncode == 0
    return _doctor_check(
        "docker",
        status="ok" if healthy else "warning",
        required=False,
        summary="Docker daemon responds" if healthy else "Docker daemon is unavailable",
        detail=detail,
        repair_hint="" if healthy else "start Docker Desktop/Engine or use an SSH/local environment",
    )


def _default_environment_profile_id(home: RuntimeHome) -> str:
    defaults_path = home.project_root / "configs" / "runtime-v3" / "defaults.yaml"
    try:
        raw = yaml.safe_load(defaults_path.read_text(encoding="utf-8-sig")) or {}
    except (OSError, yaml.YAMLError):
        return ""
    environment = (raw.get("runtime") or {}).get("environment")
    return str(environment.get("profile") or "").strip() if isinstance(environment, dict) else ""


def _browser_check(
    home: RuntimeHome,
    *,
    probe: bool,
) -> dict[str, Any]:
    profile_id = _default_environment_profile_id(home)
    if not profile_id:
        return _doctor_check(
            "browser_runtime",
            status="warning",
            required=False,
            summary="Default execution profile does not declare a browser runtime",
            repair_hint="set runtime.environment.profile in configs/runtime-v3/defaults.yaml",
        )
    try:
        environment = environment_profile_store(home).get_profile(profile_id)
    except Exception as exc:  # noqa: BLE001 - doctor returns structured details
        return _doctor_check(
            "browser_runtime",
            status="warning",
            required=False,
            summary="Default execution profile could not be resolved for browser diagnostics",
            detail=f"{type(exc).__name__}: {exc}",
            repair_hint=f"netsec env show {profile_id}",
        )
    if not environment.supports_browser:
        return _doctor_check(
            "browser_runtime",
            status="ok",
            required=False,
            summary=f"Default profile {profile_id!r} does not advertise browser capability",
        )
    driver = create_browser_driver(environment)
    if driver is None:
        return _doctor_check(
            "browser_runtime",
            status="warning",
            required=False,
            summary="Default profile advertises browser capability but no driver is constructible",
            repair_hint="python -m pip install -e '.[browser]' && python -m playwright install chromium",
        )
    try:
        if not probe:
            return _doctor_check(
                "browser_runtime",
                status="ok",
                required=False,
                summary="Browser runtime is configured; run netsec doctor --probe to launch Chromium",
                detail=profile_id,
            )
        result = driver.probe()
        available = str(result.get("status") or "") == "available"
        return _doctor_check(
            "browser_runtime",
            status="ok" if available else "warning",
            required=False,
            summary="Browser runtime probe passed" if available else "Browser runtime probe failed",
            detail=str(result.get("detail") or "")[:800],
            repair_hint=(
                ""
                if available
                else "install the browser extra and Chromium, or configure a valid browser_executable"
            ),
        )
    finally:
        driver.close_all()


def _profile_readiness_check(
    home: RuntimeHome,
    profile_id: str,
    *,
    probe: bool,
) -> dict[str, Any]:
    try:
        readiness = check_environment_profile(home, profile_id, probe=probe)
    except Exception as exc:  # noqa: BLE001 - doctor returns structured details
        return _doctor_check(
            f"environment:{profile_id}",
            status="blocked",
            required=True,
            summary=f"Environment profile {profile_id!r} failed readiness",
            detail=f"{type(exc).__name__}: {exc}",
            repair_hint=f"netsec env show {profile_id} --home {home.root}",
        )
    status = str(readiness.get("status") or "blocked")
    mapped = "ok" if status == "ready" else "blocked" if status == "blocked" else "warning"
    counts = readiness.get("capability_counts") or {}
    hints = [str(item) for item in readiness.get("warnings") or () if str(item)]
    if not hints:
        hints = [
            f"{item.get('capability_id')}: {item.get('reason')}"
            for item in (readiness.get("capability_issues") or ())[:4]
            if item.get("reason")
        ]
    return _doctor_check(
        f"environment:{profile_id}",
        status=mapped,
        required=True,
        summary=f"Environment profile {profile_id!r}: {status}",
        detail=(
            f"available={counts.get('available', 0)} "
            f"unverified={counts.get('unverified', 0)} "
            f"unavailable={counts.get('unavailable', 0)}"
        ),
        repair_hint="; ".join(hints)[:800],
    )


def diagnose_runtime_home(
    home: RuntimeHome,
    *,
    probe: bool = False,
    environment_profile: str = "",
) -> dict[str, Any]:
    checks = [
        _python_check(),
        _dependency_check(),
        _home_check(home),
        _secrets_permission_check(home),
        _profile_catalog_check(home),
        _control_plane_check(home),
        _browser_check(home, probe=probe),
        _ssh_check(probe),
        _docker_check(probe),
    ]
    if environment_profile:
        checks.append(
            _profile_readiness_check(home, environment_profile, probe=probe)
        )
    if any(item["status"] == "blocked" and item["required"] for item in checks):
        status = "blocked"
    elif any(item["status"] in {"warning", "blocked"} for item in checks):
        status = "degraded"
    else:
        status = "ready"
    repairs = tuple(
        dict.fromkeys(
            str(item["repair_hint"])
            for item in checks
            if item.get("repair_hint") and item.get("status") != "ok"
        )
    )
    return {
        "schema_version": DOCTOR_SCHEMA_VERSION,
        "status": status,
        "probe": bool(probe),
        "home": str(home.root),
        "path_profile": home.path_profile,
        "environment_profile": environment_profile,
        "checks": checks,
        "repair_actions": repairs,
    }


__all__ = [
    "DOCTOR_SCHEMA_VERSION",
    "capability_preflight_for_environment",
    "check_environment_profile",
    "diagnose_runtime_home",
    "environment_profile_store",
    "initialize_runtime_home",
]
