from __future__ import annotations

import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "web_intel"))

from netsec_control_plane.runtime_v3_capability_results import (  # noqa: E402
    normalize_observation,
)
from netsec_runtime_v3_contracts import Observation  # noqa: E402


def _observation(kind: str, payload: dict, *, target: str = "workspace") -> Observation:
    return Observation(
        observation_id=f"obs-{kind}",
        run_id="run-workspace-results",
        step=1,
        kind=kind,
        source_capability="fixture.workspace",
        trust_level="capability",
        summary=f"{kind} completed",
        target=target,
        payload=payload,
    )


def test_process_and_source_outputs_are_classified_without_leaking_content() -> None:
    process = normalize_observation(
        _observation(
            "process_result",
            {
                "stdout": "token=stdout-secret",
                "stderr": "password=stderr-secret",
                "exit_code": 0,
            },
        )
    )
    assert process.unclassified is False
    assert process.coverage[0].surface == "process"
    assert process.signals[0].signal_type == "process_result"
    dumped_process = str(process.model_dump(mode="json"))
    assert "stdout-secret" not in dumped_process
    assert "stderr-secret" not in dumped_process

    source = normalize_observation(
        _observation(
            "source_file",
            {"body": b"API_TOKEN=source-secret\n", "exists": True},
            target="src/app.py",
        )
    )
    assert source.unclassified is False
    assert source.assets[0].asset_type == "source_file"
    assert source.assets[0].value == "src/app.py"
    assert source.assets[0].attributes["content_bytes"] == 24
    assert len(source.assets[0].attributes["sha256"]) == 64
    assert "source-secret" not in str(source.model_dump(mode="json"))


def test_capability_results_omit_legacy_redaction_placeholders_from_visible_text() -> None:
    observation = _observation(
        "process_result",
        {"stdout": "token=legacy-secret", "stderr": "", "exit_code": 0},
    ).model_copy(
        update={
            "summary": (
                "Shell completed token=[REDACTED] "
                "[encoded data omitted]（敏感内容已隐去）"
            )
        }
    )

    result = normalize_observation(observation)
    dumped = str(result.model_dump(mode="json"))

    assert "[REDACTED]" not in dumped
    assert "[encoded data omitted]" not in dumped
    assert "敏感内容已隐去" not in dumped
    assert "legacy-secret" not in dumped
    assert result.signals
    assert result.signals[0].summary.startswith("Shell completed")


def test_workspace_patch_file_and_git_results_project_typed_coverage() -> None:
    patched = normalize_observation(
        _observation(
            "workspace_patch",
            {
                "path": "src/app.py",
                "hunks": 2,
                "sha256": "a" * 64,
                "truncated": False,
            },
            target="src/app.py",
        )
    )
    assert patched.unclassified is False
    assert patched.assets[0].asset_type == "source_file"
    assert patched.assets[0].attributes["hunks"] == 2
    assert patched.coverage[0].surface == "repair"
    assert patched.signals[0].signal_type == "workspace_patch"

    written = normalize_observation(
        _observation(
            "workspace_file",
            {
                "path": "src/created.py",
                "bytes": 12,
                "sha256": hashlib.sha256(b"hello world\n").hexdigest(),
            },
            target="src/created.py",
        )
    )
    assert written.unclassified is False
    assert written.assets[0].value == "src/created.py"
    assert written.signals[0].signal_type == "workspace_file"

    git = normalize_observation(
        _observation(
            "workspace.git.diff",
            {
                "stdout": "Authorization: Bearer git-secret",
                "stderr": "password=git-error-secret",
                "exit_code": 1,
            },
            target="source/repository",
        )
    )
    assert git.unclassified is False
    assert git.assets[0].asset_type == "source_repository"
    assert git.coverage[0].surface == "source_git"
    assert git.signals[0].details["exit_code"] == 1
    dumped_git = str(git.model_dump(mode="json"))
    assert "git-secret" not in dumped_git
    assert "git-error-secret" not in dumped_git


def test_container_results_preserve_security_signal_counts_without_values() -> None:
    dockerfile = normalize_observation(
        _observation(
            "container_dockerfile",
            {
                "source": "Dockerfile",
                "format": "dockerfile",
                "stage_count": 2,
                "stages": [
                    {"signals": ["base_image_unpinned", "runs_as_root"]},
                    {"signals": ["sensitive_environment_key"]},
                ],
                "truncated": False,
                "secret": "container-secret",
            },
            target="Dockerfile",
        )
    )
    assert dockerfile.unclassified is False
    assert dockerfile.assets[0].asset_type == "source_file"
    assert dockerfile.coverage[0].surface == "container"
    signal = dockerfile.signals[0]
    assert signal.signal_type == "container_security_signals"
    assert signal.details["stage_count"] == 2
    assert signal.details["signal_count"] == 3
    assert "container-secret" not in str(dockerfile.model_dump(mode="json"))
