"""Product entry for compiling and running operator benchmark briefs."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import uuid
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from fastapi import HTTPException, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field, model_validator

from agent.providers.process_environment import inherited_process_environment
from agent.runtime.secret_scan import contains_inline_secret


BENCHMARK_BRIEF_JOB_SCHEMA_VERSION = (
    "netsec.runtime_v3_benchmark_brief_job/1"
)
_SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$")
_ENV_REFERENCE = re.compile(r"\$\{ENV:([A-Z_][A-Z0-9_]{0,127})\}")
_SENSITIVE_KEYS = frozenset(
    {
        "api_key",
        "apikey",
        "authorization",
        "cookie",
        "password",
        "secret",
        "token",
    }
)
_PROVIDER_KEYS = frozenset(
    {
        "type",
        "provider_name",
        "provider",
        "base_url",
        "api_path",
        "model",
        "api_key_env",
        "auth_env",
        "timeout_seconds",
        "pricing",
        "headers",
        "backend",
    }
)


class BenchmarkBriefSubmission(BaseModel):
    model_config = ConfigDict(extra="forbid")

    brief_text: str = Field(min_length=1, max_length=120_000)
    provider_config: dict[str, Any] | None = None
    contract: dict[str, Any] | None = None
    target_scopes: tuple[str, ...] = Field(default_factory=tuple, max_length=32)
    budget_overrides: dict[str, int | float] = Field(default_factory=dict)
    execute: bool = False

    @model_validator(mode="after")
    def validate_submission(self) -> BenchmarkBriefSubmission:
        if contains_inline_secret(self.brief_text):
            raise ValueError(
                "benchmark brief contains a high-confidence inline credential"
            )
        if self.provider_config is not None:
            unknown = set(self.provider_config) - _PROVIDER_KEYS
            if unknown:
                raise ValueError(
                    "provider_config contains unsupported fields: "
                    + ", ".join(sorted(unknown))
                )
        for label, value in (
            ("provider_config", self.provider_config),
            ("contract", self.contract),
        ):
            if value is not None:
                _reject_inline_credentials(value, path=label)
        return self


class BenchmarkBriefJob(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[
        "netsec.runtime_v3_benchmark_brief_job/1"
    ] = BENCHMARK_BRIEF_JOB_SCHEMA_VERSION
    job_id: str
    status: Literal["compiled", "running", "completed", "failed"]
    benchmark_id: str = ""
    owner_user_id: str = ""
    created_at: str
    updated_at: str
    compile_dir: str = ""
    sessions_dir: str = ""
    suite_path: str = ""
    log_path: str = ""
    pid: int | None = None
    compilation: dict[str, Any] | None = None
    result: dict[str, Any] | None = None
    error: str = ""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _reject_inline_credentials(
    value: Any,
    *,
    path: str,
) -> None:
    if isinstance(value, str):
        if contains_inline_secret(value):
            raise ValueError(f"{path} contains a high-confidence inline credential")
        return
    if isinstance(value, Mapping):
        for raw_key, item in value.items():
            key = str(raw_key)
            normalized = re.sub(r"[^a-z0-9]+", "_", key.casefold()).strip("_")
            if (
                (
                    normalized in _SENSITIVE_KEYS
                    or normalized.endswith(
                        ("_api_key", "_authorization", "_cookie", "_password", "_secret", "_token")
                    )
                )
                and isinstance(item, str)
                and item.strip()
                and not _ENV_REFERENCE.search(item)
            ):
                raise ValueError(
                    f"{path}.{key} must use an environment placeholder or "
                    "environment variable name, not an inline credential"
                )
            _reject_inline_credentials(item, path=f"{path}.{key}")
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            _reject_inline_credentials(item, path=f"{path}[{index}]")


def _atomic_private_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(text, encoding="utf-8", newline="\n")
    try:
        os.chmod(temporary, 0o600)
    except OSError:
        pass
    os.replace(temporary, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _env_names(value: Any) -> set[str]:
    names: set[str] = set()

    def walk(item: Any) -> None:
        if isinstance(item, str):
            names.update(_ENV_REFERENCE.findall(item))
        elif isinstance(item, Mapping):
            for nested in item.values():
                walk(nested)
        elif isinstance(item, (list, tuple)):
            for nested in item:
                walk(nested)

    walk(value)
    return names


def _redact(text: str, secrets: Sequence[str]) -> str:
    redacted = str(text or "")
    for value in sorted(
        {item for item in secrets if item},
        key=len,
        reverse=True,
    ):
        redacted = redacted.replace(value, "[REDACTED]")
    return redacted[:2000]


def _json_output(text: str) -> dict[str, Any]:
    stripped = str(text or "").strip()
    if not stripped:
        raise ValueError("benchmark CLI returned no JSON output")
    try:
        value = json.loads(stripped)
    except json.JSONDecodeError:
        start = stripped.find("{")
        end = stripped.rfind("}")
        if start < 0 or end <= start:
            raise ValueError("benchmark CLI returned invalid JSON") from None
        try:
            value = json.loads(stripped[start : end + 1])
        except json.JSONDecodeError as exc:
            raise ValueError("benchmark CLI returned invalid JSON") from exc
    if not isinstance(value, dict):
        raise ValueError("benchmark CLI JSON output must be an object")
    return value


class BenchmarkBriefService:
    """Compile through the portable CLI and optionally run it detached."""

    def __init__(
        self,
        runtime_home: str | Path,
        *,
        secret_store: Any | None = None,
        model_config_store: Any | None = None,
        cli_command: Sequence[str] | None = None,
    ) -> None:
        self.runtime_home = Path(runtime_home).expanduser().resolve()
        self.jobs_root = self.runtime_home / "state" / "benchmark-brief-jobs"
        self.secret_store = secret_store
        self.model_config_store = model_config_store
        self.cli_command = tuple(cli_command or ())
        self._processes: dict[str, subprocess.Popen[bytes]] = {}

    def _provider_config(
        self,
        request: BenchmarkBriefSubmission,
        *,
        owner: str | None,
    ) -> dict[str, Any]:
        if request.provider_config:
            return dict(request.provider_config)
        if self.model_config_store is None:
            raise ValueError(
                "provider_config is required when no control-plane model is configured"
            )
        document = self.model_config_store.get_config_document(owner)
        provider = {
            "type": "openai_compatible",
            "provider_name": str(getattr(document, "provider", "") or "").strip(),
            "backend": str(getattr(document, "backend", "") or "").strip(),
            "base_url": str(getattr(document, "base_url", "") or "").strip(),
            "api_path": str(getattr(document, "api_path", "") or "").strip(),
            "model": str(getattr(document, "model", "") or "").strip(),
            "api_key_env": str(getattr(document, "auth_env", "") or "").strip(),
        }
        if not provider["base_url"] or not provider["model"]:
            raise ValueError(
                "control-plane model provider requires base_url and model"
            )
        return provider

    def _cli_prefix(self) -> list[str]:
        if self.cli_command:
            return list(self.cli_command)
        configured = str(os.environ.get("NETSEC_BENCHMARK_CLI") or "").strip()
        if configured:
            candidate = Path(configured).expanduser()
            if candidate.is_file():
                return [str(candidate)]
            return shlex.split(configured, posix=os.name != "nt")
        executable = shutil.which("netsec")
        if executable:
            return [executable]
        if importlib.util.find_spec("netsec_runtime_v3_cli.cli") is not None:
            return [sys.executable, "-m", "netsec_runtime_v3_cli.cli"]
        raise RuntimeError(
            "portable benchmark CLI is not installed; set NETSEC_BENCHMARK_CLI"
        )

    def _resolve_environment(
        self,
        names: set[str],
        *,
        owner: str | None,
        required: bool,
    ) -> dict[str, str]:
        model_secrets: Mapping[str, str] = {}
        if self.model_config_store is not None:
            try:
                model_secrets = self.model_config_store.secret_environment(owner)
            except Exception:  # noqa: BLE001 - fall back to other stores
                model_secrets = {}
        resolved: dict[str, str] = {}
        missing: list[str] = []
        for name in sorted(names):
            value = ""
            if self.secret_store is not None:
                try:
                    if self.secret_store.has_secret(name, owner=owner):
                        value = str(self.secret_store.get_secret(name, owner=owner))
                except Exception:  # noqa: BLE001 - try next credential source
                    value = ""
            if not value:
                value = str(model_secrets.get(name) or "")
            if not value:
                value = str(os.environ.get(name) or "")
            if value:
                resolved[name] = value
            else:
                missing.append(name)
        if required and missing:
            raise ValueError(
                "required benchmark credentials are not configured: "
                + ", ".join(missing)
            )
        return resolved

    def _child_environment(
        self,
        secrets: Mapping[str, str],
    ) -> dict[str, str]:
        environment = inherited_process_environment()
        environment["NETSEC_HOME"] = str(self.runtime_home)
        environment.update({key: str(value) for key, value in secrets.items()})
        return environment

    def _budget_arguments(self, values: Mapping[str, int | float]) -> list[str]:
        mapping = {
            "max_steps": "--max-steps",
            "max_cost_usd": "--max-cost-usd",
            "max_uncached_tokens": "--max-uncached-tokens",
            "max_total_tokens": "--max-total-tokens",
            "max_tool_calls": "--max-tool-calls",
        }
        arguments: list[str] = []
        for key, flag in mapping.items():
            if key in values:
                arguments.extend((flag, str(values[key])))
        return arguments

    def _job_dir(self, job_id: str) -> Path:
        if not _SAFE_ID.fullmatch(job_id):
            raise KeyError(job_id)
        return self.jobs_root / job_id

    def _write_job(self, job: BenchmarkBriefJob) -> None:
        path = self._job_dir(job.job_id) / "job.json"
        _atomic_private_write(path, job.model_dump_json(indent=2) + "\n")

    def _compiled_env_names(self, compile_dir: Path) -> set[str]:
        names: set[str] = set()
        for pattern in ("*.yaml", "*.yml", "*.json"):
            for path in compile_dir.rglob(pattern):
                if not path.is_file():
                    continue
                try:
                    names.update(_ENV_REFERENCE.findall(path.read_text(encoding="utf-8")))
                except OSError:
                    continue
        return names

    def submit(
        self,
        request: BenchmarkBriefSubmission,
        *,
        owner: str | None = None,
    ) -> BenchmarkBriefJob:
        provider = self._provider_config(request, owner=owner)
        job_id = f"brief-{uuid.uuid4().hex}"
        job_dir = self._job_dir(job_id)
        compile_dir = job_dir / "compiled"
        sessions_dir = job_dir / "sessions"
        compile_dir.mkdir(parents=True, exist_ok=True)
        sessions_dir.mkdir(parents=True, exist_ok=True)

        brief_path = job_dir / "sp.md"
        provider_path = job_dir / "provider.json"
        contract_path = job_dir / "contract.json"
        _atomic_private_write(brief_path, request.brief_text)
        _atomic_private_write(
            provider_path,
            json.dumps(provider, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        )
        compile_required = _env_names(provider)
        provider_api_key_env = str(
            provider.get("api_key_env") or provider.get("auth_env") or ""
        ).strip()
        if provider_api_key_env:
            compile_required.add(provider_api_key_env)
        if request.contract is not None:
            _atomic_private_write(
                contract_path,
                json.dumps(
                    request.contract,
                    ensure_ascii=False,
                    indent=2,
                    sort_keys=True,
                )
                + "\n",
            )
        resolved = self._resolve_environment(
            compile_required,
            owner=owner,
            required=True,
        )
        prefix = self._cli_prefix()
        command = [
            *prefix,
            "competition",
            "--brief",
            str(brief_path),
            "--provider-config",
            str(provider_path),
            "--sessions-dir",
            str(sessions_dir),
            "--compile-dir",
            str(compile_dir),
        ]
        if request.contract is not None:
            command.extend(("--brief-contract", str(contract_path)))
        for scope in request.target_scopes:
            command.extend(("--target-scope", str(scope)))
        command.extend(self._budget_arguments(request.budget_overrides))

        now = _utc_now()
        job = BenchmarkBriefJob(
            job_id=job_id,
            status="compiled",
            owner_user_id=str(owner or ""),
            created_at=now,
            updated_at=now,
            compile_dir=str(compile_dir),
            sessions_dir=str(sessions_dir),
        )
        try:
            completed = subprocess.run(
                command,
                cwd=str(job_dir),
                env=self._child_environment(resolved),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=300,
                check=False,
            )
        except Exception as exc:  # noqa: BLE001 - API boundary
            job.status = "failed"
            job.error = f"benchmark CLI launch failed: {type(exc).__name__}"
            job.updated_at = _utc_now()
            self._write_job(job)
            return job
        if completed.returncode != 0:
            job.status = "failed"
            job.error = _redact(completed.stderr, tuple(resolved.values())) or (
                f"benchmark CLI exited with code {completed.returncode}"
            )
            job.updated_at = _utc_now()
            self._write_job(job)
            return job
        try:
            output = _json_output(completed.stdout)
            compilation = output.get("compilation")
            if not isinstance(compilation, Mapping):
                raise ValueError("benchmark CLI output omitted compilation")
            benchmark_id = str(compilation.get("benchmark_id") or "")
            suite_path = str(compilation.get("suite_path") or "")
            if not benchmark_id or not suite_path:
                raise ValueError("benchmark compilation is incomplete")
            job.benchmark_id = benchmark_id
            job.suite_path = suite_path
            job.compilation = dict(compilation)
            job.updated_at = _utc_now()
            self._write_job(job)
        except Exception as exc:  # noqa: BLE001 - API boundary
            job.status = "failed"
            job.error = _redact(str(exc), tuple(resolved.values()))
            job.updated_at = _utc_now()
            self._write_job(job)
            return job
        if not request.execute:
            return job

        try:
            execution_secrets = self._resolve_environment(
                self._compiled_env_names(compile_dir) | compile_required,
                owner=owner,
                required=True,
            )
        except ValueError as exc:
            job.status = "failed"
            job.error = str(exc)
            job.updated_at = _utc_now()
            self._write_job(job)
            return job
        execute_command = [
            *prefix,
            "competition",
            "--benchmark",
            suite_path,
            "--sessions-dir",
            str(sessions_dir),
        ]
        log_path = job_dir / "run.log"
        job.log_path = str(log_path)
        try:
            with log_path.open("ab") as log_handle:
                popen_kwargs: dict[str, Any] = {
                    "cwd": str(job_dir),
                    "env": self._child_environment(execution_secrets),
                    "stdin": subprocess.DEVNULL,
                    "stdout": log_handle,
                    "stderr": subprocess.STDOUT,
                }
                if os.name == "nt":
                    popen_kwargs["creationflags"] = (
                        getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
                        | getattr(subprocess, "DETACHED_PROCESS", 0)
                    )
                else:
                    popen_kwargs["start_new_session"] = True
                process = subprocess.Popen(execute_command, **popen_kwargs)
        except Exception as exc:  # noqa: BLE001 - API boundary
            job.status = "failed"
            job.error = f"benchmark execution launch failed: {type(exc).__name__}"
            job.updated_at = _utc_now()
            self._write_job(job)
            return job
        self._processes[job_id] = process
        job.status = "running"
        job.pid = int(process.pid)
        job.updated_at = _utc_now()
        self._write_job(job)
        return job

    def get(
        self,
        job_id: str,
        *,
        owner: str | None = None,
        is_admin: bool = False,
    ) -> BenchmarkBriefJob:
        job_dir = self._job_dir(job_id)
        path = job_dir / "job.json"
        try:
            job = BenchmarkBriefJob.model_validate_json(
                path.read_text(encoding="utf-8")
            )
        except (OSError, ValueError):
            raise KeyError(job_id) from None
        if (
            not is_admin
            and job.owner_user_id
            and str(owner or "") != job.owner_user_id
        ):
            raise KeyError(job_id)
        if job.status != "running":
            return job

        result_path = (
            Path(job.sessions_dir)
            / f"{job.benchmark_id}.benchmark-result.json"
        )
        if result_path.is_file():
            try:
                result = json.loads(result_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                result = None
            if isinstance(result, Mapping):
                process = self._processes.pop(job_id, None)
                if process is not None:
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        self._processes[job_id] = process
                job.result = dict(result)
                job.status = (
                    "completed" if int(result.get("exit_code") or 0) == 0 else "failed"
                )
                if job.status == "failed":
                    job.error = "benchmark completed with failures"
                job.updated_at = _utc_now()
                self._write_job(job)
                return job

        process = self._processes.get(job_id)
        if process is not None:
            returncode = process.poll()
            if returncode is None:
                return job
            self._processes.pop(job_id, None)
            job.status = "failed"
            job.error = (
                f"benchmark process exited with code {returncode} "
                "without a suite result"
            )
            job.updated_at = _utc_now()
            self._write_job(job)
            return job
        if job.pid and not _pid_alive(job.pid):
            job.status = "failed"
            job.error = (
                "benchmark process is no longer running and produced no suite result"
            )
            job.updated_at = _utc_now()
            self._write_job(job)
        return job

    def list_jobs(
        self,
        *,
        owner: str | None = None,
        is_admin: bool = False,
        limit: int = 50,
    ) -> list[BenchmarkBriefJob]:
        if not self.jobs_root.is_dir():
            return []
        jobs: list[BenchmarkBriefJob] = []
        for path in sorted(self.jobs_root.glob("*/job.json")):
            try:
                job = BenchmarkBriefJob.model_validate_json(
                    path.read_text(encoding="utf-8")
                )
            except (OSError, ValueError):
                continue
            if (
                not is_admin
                and job.owner_user_id
                and str(owner or "") != job.owner_user_id
            ):
                continue
            jobs.append(job)
        jobs.sort(key=lambda item: item.updated_at, reverse=True)
        return jobs[: max(1, min(int(limit), 200))]


def _pid_alive(pid: int) -> bool:
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes

            process_query_limited_information = 0x1000
            still_active = 259
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.OpenProcess.argtypes = [
                wintypes.DWORD,
                wintypes.BOOL,
                wintypes.DWORD,
            ]
            kernel32.OpenProcess.restype = wintypes.HANDLE
            kernel32.GetExitCodeProcess.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(wintypes.DWORD),
            ]
            kernel32.GetExitCodeProcess.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL
            handle = kernel32.OpenProcess(
                process_query_limited_information,
                False,
                int(pid),
            )
            if not handle:
                return False
            try:
                exit_code = wintypes.DWORD()
                if not kernel32.GetExitCodeProcess(
                    handle,
                    ctypes.byref(exit_code),
                ):
                    return False
                return int(exit_code.value) == still_active
            finally:
                kernel32.CloseHandle(handle)
        except Exception:  # noqa: BLE001 - liveness is best-effort
            return False
    try:
        os.kill(int(pid), 0)
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def register_runtime_v3_benchmark_brief_routes(
    app: Any,
    *,
    service: BenchmarkBriefService,
    owner_resolver: Callable[[Request], tuple[str | None, bool]] | None = None,
) -> None:
    def owner(http_request: Request) -> tuple[str | None, bool]:
        if owner_resolver is None:
            return None, True
        return owner_resolver(http_request)

    @app.post(
        "/runtime-v3/benchmark-briefs",
        response_model=BenchmarkBriefJob,
        status_code=201,
    )
    def submit_runtime_v3_benchmark_brief(
        submission: BenchmarkBriefSubmission,
        http_request: Request,
        response: Response,
    ) -> BenchmarkBriefJob:
        current_owner, _is_admin = owner(http_request)
        try:
            job = service.submit(submission, owner=current_owner)
        except (ValueError, RuntimeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if job.status == "failed":
            raise HTTPException(status_code=400, detail=job.error or "benchmark brief failed")
        response.status_code = 202 if submission.execute else 201
        return job

    @app.get(
        "/runtime-v3/benchmark-briefs/{job_id}",
        response_model=BenchmarkBriefJob,
    )
    def get_runtime_v3_benchmark_brief(
        job_id: str,
        http_request: Request,
    ) -> BenchmarkBriefJob:
        current_owner, is_admin = owner(http_request)
        try:
            return service.get(
                job_id,
                owner=current_owner,
                is_admin=is_admin,
            )
        except KeyError:
            raise HTTPException(status_code=404, detail="benchmark brief job not found") from None

    @app.get(
        "/runtime-v3/benchmark-briefs",
        response_model=list[BenchmarkBriefJob],
    )
    def list_runtime_v3_benchmark_briefs(
        http_request: Request,
        limit: int = Query(default=50, ge=1, le=200),
    ) -> list[BenchmarkBriefJob]:
        current_owner, is_admin = owner(http_request)
        return service.list_jobs(
            owner=current_owner,
            is_admin=is_admin,
            limit=limit,
        )


__all__ = [
    "BENCHMARK_BRIEF_JOB_SCHEMA_VERSION",
    "BenchmarkBriefJob",
    "BenchmarkBriefService",
    "BenchmarkBriefSubmission",
    "register_runtime_v3_benchmark_brief_routes",
]
