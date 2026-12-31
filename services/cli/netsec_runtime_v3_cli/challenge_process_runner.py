"""Killable child-process execution for one headless ChallengeSession."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import yaml
import agent
import netsec_runtime_v3_contracts

from netsec_runtime_v3_contracts import RunStatus, TerminationReason

from .headless import (
    HeadlessInfrastructureError,
    HeadlessResult,
    LoadedHeadlessChallenge,
)
from .headless_publication import resolve_publication_paths


class SubprocessHeadlessRunner:
    """Run one challenge in a killable child process with a hard wall deadline."""

    def run(
        self,
        challenge: LoadedHeadlessChallenge,
        *,
        provider_builder: Any,
        cancel_event: threading.Event,
        resume: bool = False,
    ) -> HeadlessResult:
        del provider_builder
        runtime_config = challenge.base_dir / ".runtime-challenge.yaml"
        runtime_config.write_text(
            yaml.safe_dump(
                challenge.config.model_dump(mode="json"),
                sort_keys=True,
                allow_unicode=True,
            ),
            encoding="utf-8",
        )
        command = [
            sys.executable,
            "-m",
            "netsec_runtime_v3_cli.cli",
            "run",
            "--task",
            str(runtime_config),
        ]
        if resume:
            command.append("--resume")
        cli_root = Path(__file__).resolve().parents[1]
        repo_root = Path(agent.__file__).resolve().parents[1]
        service_roots = tuple(
            candidate
            for candidate in (
                cli_root.parent / "control_plane",
                cli_root.parent / "web_intel",
                cli_root.parent / "execution",
                cli_root.parent / "knowledge",
                cli_root.parent / "skills",
            )
            if candidate.is_dir()
        )
        python_paths = (
            cli_root,
            *service_roots,
            repo_root,
            Path(netsec_runtime_v3_contracts.__file__).resolve().parents[1],
        )
        environment = dict(os.environ)
        existing_paths = environment.get("PYTHONPATH", "")
        environment["PYTHONPATH"] = os.pathsep.join(
            dict.fromkeys(
                (
                    *(str(path) for path in python_paths),
                    *((existing_paths,) if existing_paths else ()),
                )
            )
        )
        process = subprocess.Popen(
            command,
            cwd=challenge.base_dir,
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline = time.monotonic() + challenge.config.limits.wall_time_seconds
        forced_status: RunStatus | None = None
        forced_reason: TerminationReason | None = None
        while process.poll() is None:
            if cancel_event.is_set():
                forced_status = RunStatus.CANCELLED
                forced_reason = TerminationReason.CANCELLED
                break
            if time.monotonic() >= deadline:
                forced_status = RunStatus.FAILED
                forced_reason = TerminationReason.DEADLINE_EXCEEDED
                break
            time.sleep(0.05)
        if forced_status is not None:
            process.kill()
        stdout, stderr = process.communicate()
        publication_paths = resolve_publication_paths(
            challenge.config.publication,
            challenge.base_dir,
        )
        database_path = (
            publication_paths.database_path
            if publication_paths is not None
            else (challenge.base_dir / challenge.config.paths.database).resolve()
        )
        artifact_dir = (
            challenge.base_dir / challenge.config.paths.artifacts
        ).resolve()
        result_path = artifact_dir / "result.json"
        report_path = artifact_dir / "report.md"
        if forced_status is not None:
            return HeadlessResult(
                run_id=challenge.config.run_id,
                status=forced_status,
                reason=forced_reason or TerminationReason.PLATFORM_FAILED,
                exit_code=20,
                database_path=str(database_path),
                result_path=str(result_path),
                report_path=str(report_path),
                report_status=(
                    "failed" if forced_status == RunStatus.FAILED else "pending"
                ),
            )
        try:
            payload = json.loads(stdout)
        except json.JSONDecodeError as exc:
            raise HeadlessInfrastructureError(
                "headless subprocess returned invalid JSON: "
                f"{stdout[-500:]}; stderr={stderr[-500:]}"
            ) from exc
        return HeadlessResult(
            run_id=str(payload["run_id"]),
            status=RunStatus(str(payload["status"])),
            reason=TerminationReason(str(payload["reason"])),
            exit_code=int(payload["exit_code"]),
            database_path=str(payload["database_path"]),
            result_path=str(payload["result_path"]),
            report_path=str(payload["report_path"]),
            report_status=str(payload["report_status"]),
            answer=str(payload.get("answer") or ""),
            project_id=str(payload.get("project_id") or ""),
            work_session_id=str(payload.get("work_session_id") or ""),
            provider_failure=(
                dict(payload.get("provider_failure") or {})
                if isinstance(payload.get("provider_failure"), dict)
                else {}
            ),
        )
