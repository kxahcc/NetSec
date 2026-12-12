from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]


def test_core_web_and_agent_runtime_dependencies_are_pinned() -> None:
    requirements = (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8")

    for pin in (
        "pydantic==2.12.4",
        "fastapi==0.139.2",
        "starlette==1.0.0",
        "langchain-core==1.5.2",
        "langgraph==1.1.10",
    ):
        assert pin in requirements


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
    assert "Package content is exact HEAD" in script
    assert "working_tree_dirty" in script
    assert "working_tree_changes_ignored" in script
    assert "prepare-v2-kali-release.ps1" in script
    assert "deploy/scripts/kali/verify-v2-package.sh" in script
    assert '"bash deploy/scripts/kali/bootstrap-v2-control-plane.sh"' in script
    assert "requiredDocPaths" in script
    assert '"Kali*.md"' in script
    assert '"NetSec Agent V2*.md"' in script
    assert '$requiredPaths += @($requiredDocPaths)' in script
    assert "host_target_loop.py" in script
    assert "configs/runtime-v3.defaults.yaml" in script
    assert "configs/runtime-v3-environment-profiles.yaml" in script
    assert "configs/runtime-v3-tool-migration.yaml" not in script
    assert "configs/runtime-v3-adapters.yaml" in script
    assert "configs/runtime-v3-metrics-baseline.json" in script
    assert "bootstrap-knowledge-stack.sh" in script
    assert "bootstrap-mcp-connectors.sh" in script
    assert "run-mcp-connector.sh" in script
    assert "import-cyberstrike-knowledge.sh" in script
    assert "knowledge/import-sources/cyberstrike/manifest.json" in script
    assert "skills/TRAILOFBITS_LICENSE" in script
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
    # `$Args` is a PowerShell automatic variable; using it as the git argument
    # array silently executes `git` without a subcommand and poisons the
    # provenance report while the package manifest remains correct.
    assert "param([string[]]$GitArgs)" in script
    assert "git @GitArgs" in script
    assert "param([string[]]$Args)" not in script


def test_kali_package_verifier_is_read_only_and_checks_manifest() -> None:
    verifier = (REPO_ROOT / "deploy" / "scripts" / "kali" / "verify-v2-package.sh").read_text(encoding="utf-8")

    assert "NETSEC_PACKAGE_MANIFEST.json" in verifier
    assert "NETSEC_SBOM.cdx.json" in verifier
    assert "netsec.v2.kali_package_manifest/1" in verifier
    assert "netsec.v2.sbom/1" in verifier
    assert "CycloneDX" in verifier
    assert "--strict-clean" in verifier
    assert "package cannot be treated as an exact source snapshot" in verifier
    assert "required_paths" in verifier
    assert "bash -n" in verifier
    assert "bootstrap-v2-control-plane.sh" in verifier
    assert "bootstrap-knowledge-stack.sh" in verifier
    assert "bootstrap-mcp-connectors.sh" in verifier
    assert "run-mcp-connector.sh" in verifier
    assert "import-cyberstrike-knowledge.sh" in verifier
    assert "check-tooling.sh" in verifier
    assert "run-agent-worker-service.sh" in verifier
    assert "run-worker-pool-service.sh" in verifier
    assert "check-tooling.sh --json" in verifier
    assert "pip install" not in verifier
    assert "systemctl --user start" not in verifier
    assert "systemctl --user enable" not in verifier
    assert "python -m netsec_control_plane" not in verifier
    assert "agent-runtime/worker-pool:tick" not in verifier


def test_dvwa_preflight_pins_canonical_target_and_end_to_end_marker() -> None:
    preflight = (REPO_ROOT / "scripts" / "check_dvwa_preflight.ps1").read_text(
        encoding="utf-8"
    )

    assert '[string]$LabBase = "http://127.0.0.1:9100"' in preflight
    assert '[string]$ControlPlaneBase = "http://127.0.0.1:9100"' in preflight
    assert "$targetUri.Port -ne 9100" in preflight
    assert "Damn Vulnerable Web Application" in preflight
    assert "AllowNonCanonicalTarget" in preflight


def test_kali_launch_path_refuses_stale_or_dirty_code() -> None:
    launcher = (
        REPO_ROOT / "deploy" / "scripts" / "kali" / "start-control-plane.sh"
    ).read_text(encoding="utf-8")
    bootstrap = (
        REPO_ROOT / "deploy" / "scripts" / "kali" / "bootstrap-v2-control-plane.sh"
    ).read_text(encoding="utf-8")
    ensure = (REPO_ROOT / "scripts" / "ensure_control_plane.sh").read_text(
        encoding="utf-8"
    )

    assert "git status --porcelain --untracked-files=normal" in launcher
    assert 'ROOT="${NETSEC_ROOT:-/home/kali/netsec}"' in launcher
    assert 'export PYTHONPATH="$ROOT/services/api:$ROOT/services/agent-framework' in launcher
    assert '$ROOT/packages/contracts:$ROOT${PYTHONPATH:+:$PYTHONPATH}' in launcher
    assert 'frontend dependencies are missing in this package' in launcher
    assert 'export NETSEC_BUILD_COMMIT="$(git rev-parse HEAD)"' in launcher
    assert 'export NETSEC_BUILD_DIRTY="false"' in launcher
    assert "bash deploy/scripts/kali/start-control-plane.sh" in bootstrap
    assert "refusing stale/dirty control plane" in ensure
    assert 'NETSEC_PACKAGE_MANIFEST.json' in ensure
    assert 'EXPECTED_DIRTY="false"' in ensure
    assert "/health" in ensure


def test_kali_bootstrap_runs_package_verifier_when_manifest_exists() -> None:
    bootstrap = (REPO_ROOT / "deploy" / "scripts" / "kali" / "bootstrap-v2-control-plane.sh").read_text(
        encoding="utf-8"
    )

    assert '[[ -f "NETSEC_PACKAGE_MANIFEST.json" ]]' in bootstrap
    assert "bash deploy/scripts/kali/verify-v2-package.sh" in bootstrap
    assert "Package manifest not found; continuing as a source checkout/bootstrap run." in bootstrap


def test_kali_knowledge_bootstrap_configures_the_production_rag_shape() -> None:
    script = (REPO_ROOT / "deploy" / "scripts" / "kali" / "bootstrap-knowledge-stack.sh").read_text(
        encoding="utf-8"
    )
    compose = (REPO_ROOT / "deploy" / "compose" / "knowledge-stack.yaml").read_text(encoding="utf-8")

    assert "compose up -d --wait" in script
    assert "preflight|bootstrap|up|status|down|configure|migrate" in script
    assert "https://registry-1.docker.io/v2/" in script
    assert "https://ghcr.io/v2/" in script
    assert "docker pull pgvector/pgvector:pg17" in script
    assert "ghcr.io/huggingface/text-embeddings-inference:cpu-1.8" in script
    assert "HTTP 401" in script
    assert "check_service_ports" in script
    for port in ("5432", "9200", "7474", "7687", "8081", "11434"):
        assert port in script
    assert "Downloaded image layers and named data volumes are retained" in script
    assert "logs --tail=200" in script
    assert not any(line.strip().startswith("sudo systemctl disable --now") for line in script.splitlines())
    assert "ollama pull bge-m3" in script
    assert 'provider="ollama"' in script
    assert 'model="bge-m3"' in script
    assert 'provider="tei"' in script
    assert 'model="BAAI/bge-reranker-v2-m3"' in script
    assert "wait_for_reranker" in script
    assert "http://127.0.0.1:8081/health" in script
    assert "reranker:" in compose
    assert "netsec-tei-cache" in compose
    assert "plugins.security.disabled" not in compose
    assert compose.count("DISABLE_SECURITY_PLUGIN") == 1
    assert 'backend="postgresql"' in script
    assert 'provider="opensearch"' in script
    assert 'provider="neo4j"' in script
    assert "runtime/config/system.json" in script
    assert "runtime/secrets/system.env" in script
    assert "migrate_schema" in script
    assert "migrate_pgvector_schema" in script
    assert "vm.max_map_count" in script


def test_kali_mcp_bootstrap_discovers_then_approves_pinned_servers() -> None:
    script = (REPO_ROOT / "deploy" / "scripts" / "kali" / "bootstrap-mcp-connectors.sh").read_text(
        encoding="utf-8"
    )

    assert "github-security-mcp@0.1.0" in script
    assert "cve-mcp@0.2.0" in script
    assert "osint-mcp-server@0.2.0" in script
    assert "enabled=True" in script
    assert "enabled=False" in script
    assert "expose_to_llm" not in script
    assert "schema_review_status" not in script
    assert 'approval_status="pending"' in script
    assert 'approval_status="approved"' in script
    assert "approve_connectors" in script
    assert '\"persist_discovered_tools\":true' in script
    assert "runtime/config/mcp-connectors.yaml" in script
    assert "npm install" in script
    assert "npm ping" in script
    assert "npm config get proxy" in script
    assert "--fetch-timeout=60000" in script
    assert "--loglevel=notice" in script
    assert "runtime/secrets/mcp-connectors.env" in script
    assert "run-mcp-connector.sh" in script
    assert "Managed MCP package entrypoint is missing" in script

    wrapper = (REPO_ROOT / "deploy" / "scripts" / "kali" / "run-mcp-connector.sh").read_text(encoding="utf-8")
    assert "exec env -i" in wrapper
    assert "ALLOWED_SECRET_NAMES" in wrapper
    assert "GITHUB_TOKEN" in wrapper
    assert "CENSYS_API_SECRET" in wrapper


def test_cyberstrike_knowledge_import_uses_stable_versions_and_upstream_trust() -> None:
    script = (REPO_ROOT / "deploy" / "scripts" / "kali" / "import-cyberstrike-knowledge.sh").read_text(
        encoding="utf-8"
    )
    manifest = json.loads(
        (REPO_ROOT / "knowledge" / "import-sources" / "cyberstrike" / "manifest.json").read_text(encoding="utf-8")
    )

    assert manifest["entry_count"] == 2504
    bundles = [bundle for dataset in manifest["datasets"] for bundle in dataset["bundles"]]
    assert len(bundles) == 28
    assert all(
        hashlib.sha256((REPO_ROOT / "knowledge" / "import-sources" / "cyberstrike" / bundle["path"]).read_bytes()).hexdigest()
        == bundle["sha256"]
        for bundle in bundles
    )
    assert "recommended_source_id" in script
    assert "source_type=upstream" in script
    assert "trust_level=upstream_reviewed" in script
    assert "/knowledge/documents:upload" in script
    assert "hashlib.sha256" in script
    assert "Knowledge bundle hash mismatch" in script


def test_kali_tooling_checker_is_read_only_json_and_stage_aware() -> None:
    checker = (REPO_ROOT / "deploy" / "scripts" / "kali" / "check-tooling.sh").read_text(encoding="utf-8")

    assert "netsec.v2.kali_tooling_check/1" in checker
    assert "--json" in checker
    assert "--strict" in checker
    assert "passive_discovery" in checker
    assert "web_surface" in checker
    assert "boundary_detection" in checker
    assert "safe_validation" in checker
    assert "host_validation" in checker
    assert "projectdiscovery_httpx" in checker
    assert '"name": "pd-httpx"' in checker
    assert '["pd-httpx", "-version"]' in checker
    assert '["pd-httpx", "-h"]' not in checker
    assert '["httpx", "-version"]' not in checker
    assert '["httpx", "-h"]' not in checker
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
