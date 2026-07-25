from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]


def test_worker_pool_systemd_service_uses_sigint_and_wrapper() -> None:
    service = (REPO_ROOT / "deploy" / "systemd" / "netsec-v2-worker-pool@.service").read_text(encoding="utf-8")

    assert "ExecStart=/usr/bin/env bash %h/netsec/deploy/scripts/kali/run-worker-pool-service.sh %i" in service
    assert "KillSignal=SIGINT" in service
    assert "Restart=on-failure" in service
    assert "EnvironmentFile=-%h/.config/netsec-agent/v2-worker-pool/%i.env" in service


def test_worker_pool_service_wrapper_runs_safe_runner_forever_with_heartbeat() -> None:
    wrapper = (REPO_ROOT / "deploy" / "scripts" / "kali" / "run-worker-pool-service.sh").read_text(encoding="utf-8")

    assert "--worker-pool-run" in wrapper
    assert "--worker-pool-max-ticks 0" in wrapper
    assert "--worker-pool-continue-on-skip" in wrapper
    assert "--worker-pool-disable-heartbeat" in wrapper
    assert "host-runs" not in wrapper
    assert "--execute" not in wrapper
    assert "manual_review" not in wrapper


def test_worker_pool_user_service_installer_does_not_start_without_flag() -> None:
    installer = (REPO_ROOT / "deploy" / "scripts" / "kali" / "install-worker-pool-user-service.sh").read_text(
        encoding="utf-8"
    )

    assert "--enable-now" in installer
    assert 'if [[ "$ENABLE_NOW" == "1" ]]' in installer
    assert "systemctl --user enable --now" in installer
    assert "systemctl --user daemon-reload" in installer
    assert "Worker Pool Control -> External runners" in installer


def test_worker_pool_service_preflight_script_is_read_only() -> None:
    checker = (REPO_ROOT / "deploy" / "scripts" / "kali" / "check-worker-pool-service.sh").read_text(
        encoding="utf-8"
    )

    assert "--worker-pool-preflight" in checker
    assert "--worker-pool-preflight-repo" in checker
    assert "--worker-pool-preflight-python" in checker
    assert "--worker-pool-require-online-runner" in checker
    assert "--worker-pool-run " not in checker
    assert "systemctl --user start" not in checker
    assert "systemctl --user enable" not in checker
    assert "agent-runtime/worker-pool:tick" not in checker


def test_windows_kali_package_script_embeds_manifest_and_sidecars() -> None:
    script = (REPO_ROOT / "deploy" / "scripts" / "host" / "package-v2-for-kali.ps1").read_text(encoding="utf-8")

    assert "NETSEC_PACKAGE_MANIFEST.json" in script
    assert "NETSEC_SBOM.cdx.json" in script
    assert "netsec.v2.kali_package_manifest/1" in script
    assert "netsec.v2.kali_package_sidecar/1" in script
    assert "generate_v2_sbom.py" in script
    assert ".sbom.cdx.json" in script
    assert "Get-FileHash -Algorithm SHA256" in script
    assert ".manifest.json" in script
    assert ".sha256" in script
    assert "git archive --format zip --output $archive HEAD" in script
    assert "Only committed tracked files from HEAD are packaged" in script
    assert "prepare-v2-kali-release.ps1" in script
    assert "deploy/scripts/kali/verify-v2-package.sh" in script
    assert "docs/v2/Kali部署与人工验证指南.md" in script
    assert "artifacts/" in script
    assert "runtime/" in script
    assert "ref/" in script
    assert "netsec_agent.egg-info/" in script
    assert ".venv/" in script


def test_windows_kali_release_preflight_script_groups_windows_checks() -> None:
    script = (REPO_ROOT / "deploy" / "scripts" / "host" / "prepare-v2-kali-release.ps1").read_text(
        encoding="utf-8"
    )

    assert "netsec.v2.windows_kali_release_preflight/1" in script
    assert "python -m compileall" in script
    assert "tests/unit/test_agent_framework.py" in script
    assert "tests/unit/test_control_plane_api.py" in script
    assert "npm.cmd --prefix apps/web run typecheck" in script
    assert "npm.cmd --prefix apps/web run build" in script
    assert "package-v2-for-kali.ps1" in script
    assert "NETSEC_V2_KALI_HANDOFF.md" in script
    assert "git archive HEAD" in script
    assert "uncommitted changes are never included unless committed first" in script


def test_kali_package_verifier_is_read_only_and_checks_manifest() -> None:
    verifier = (REPO_ROOT / "deploy" / "scripts" / "kali" / "verify-v2-package.sh").read_text(encoding="utf-8")

    assert "NETSEC_PACKAGE_MANIFEST.json" in verifier
    assert "NETSEC_SBOM.cdx.json" in verifier
    assert "netsec.v2.kali_package_manifest/1" in verifier
    assert "netsec.v2.sbom/1" in verifier
    assert "CycloneDX" in verifier
    assert "--strict-clean" in verifier
    assert "required_paths" in verifier
    assert "bash -n" in verifier
    assert "bootstrap-v2-control-plane.sh" in verifier
    assert "check-tooling.sh" in verifier
    assert "run-agent-worker-service.sh" in verifier
    assert "run-worker-pool-service.sh" in verifier
    assert "check-tooling.sh --json" in verifier
    assert "pip install" not in verifier
    assert "systemctl --user start" not in verifier
    assert "systemctl --user enable" not in verifier
    assert "python -m netsec_control_plane" not in verifier
    assert "agent-runtime/worker-pool:tick" not in verifier


def test_kali_bootstrap_runs_package_verifier_when_manifest_exists() -> None:
    bootstrap = (REPO_ROOT / "deploy" / "scripts" / "kali" / "bootstrap-v2-control-plane.sh").read_text(
        encoding="utf-8"
    )

    assert '[[ -f "NETSEC_PACKAGE_MANIFEST.json" ]]' in bootstrap
    assert "bash deploy/scripts/kali/verify-v2-package.sh" in bootstrap
    assert "Package manifest not found; continuing as a source checkout/bootstrap run." in bootstrap


def test_kali_tooling_checker_is_read_only_json_and_stage_aware() -> None:
    checker = (REPO_ROOT / "deploy" / "scripts" / "kali" / "check-tooling.sh").read_text(encoding="utf-8")

    assert "netsec.v2.kali_tooling_check/1" in checker
    assert "--json" in checker
    assert "--strict" in checker
    assert "passive_discovery" in checker
    assert "web_surface" in checker
    assert "boundary_detection" in checker
    assert "safe_validation" in checker
    assert "host_stage_validation" in checker
    assert "projectdiscovery_httpx" in checker
    assert "native Tool Runtime adapters" in checker
    assert "External MCP connectors are optional" in checker
    assert "apt install" in checker
    assert "nmap --version" in checker
    assert "msfconsole --version" in checker
    assert "nuclei -version" in checker
    assert "subfinder -version" in checker
    assert "does not scan targets" in checker or "no scans" in checker
    assert "pip install" not in checker
    assert "systemctl --user start" not in checker
    assert "agent-runtime/worker-pool:tick" not in checker


def test_generate_v2_sbom_from_python_and_web_manifests(tmp_path: Path) -> None:
    output = tmp_path / "sbom.cdx.json"
    script = REPO_ROOT / "deploy" / "scripts" / "host" / "generate_v2_sbom.py"

    subprocess.run(
        [
            sys.executable,
            str(script),
            "--repo-root",
            str(REPO_ROOT),
            "--output",
            str(output),
            "--branch",
            "codex/v2-development",
            "--commit",
            "abcdef1234567890",
        ],
        check=True,
    )

    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["bomFormat"] == "CycloneDX"
    assert payload["specVersion"] == "1.5"
    assert any(item["name"] == "netsec:schema_version" and item["value"] == "netsec.v2.sbom/1" for item in payload["properties"])

    components = payload["components"]
    names = {item["name"] for item in components}
    assert "pydantic" in names
    assert "fastapi" in names
    assert "react" in names
    assert any(item.get("purl", "").startswith("pkg:pypi/") for item in components)
    assert any(item.get("purl", "").startswith("pkg:npm/") for item in components)
    assert payload["metadata"]["component"]["version"] == "abcdef123456"
