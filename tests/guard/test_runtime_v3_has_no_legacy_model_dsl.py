from __future__ import annotations

from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
V3_ROOTS = (
    ROOT / "services" / "agent-framework" / "netsec_agent_framework" / "runtime_v3",
    ROOT / "services" / "api" / "netsec_control_plane" / "runtime_v3_execution.py",
    ROOT / "services" / "api" / "netsec_control_plane" / "runtime_v3_model_runtime.py",
    ROOT / "services" / "api" / "netsec_control_plane" / "runtime_v3_api_models.py",
    ROOT / "services" / "runtime-v3-cli" / "netsec_runtime_v3_cli" / "portable_model.py",
    ROOT / "apps" / "web" / "src" / "components" / "runtime-v3-run-panel.tsx",
    ROOT / "apps" / "web" / "src" / "types" / "runtime-v3.ts",
)
FORBIDDEN_MODEL_DSL = (
    "obligation_id",
    "coverage_debt",
    "proof_debt",
    "settlement",
    "claim_repair",
    "report_fields",
    "oracle_response_contract",
)


def _files() -> list[Path]:
    result: list[Path] = []
    for root in V3_ROOTS:
        if root.is_file():
            result.append(root)
        else:
            result.extend(path for path in root.rglob("*") if path.suffix in {".py", ".ts", ".tsx"})
    return result


def test_runtime_v3_sources_do_not_reintroduce_legacy_model_dsl() -> None:
    violations: list[tuple[str, str]] = []
    for path in _files():
        source = path.read_text(encoding="utf-8").casefold()
        for token in FORBIDDEN_MODEL_DSL:
            if token in source:
                violations.append((str(path.relative_to(ROOT)), token))

    assert violations == []


def test_runtime_v3_has_no_v2_tool_catalog_bridge() -> None:
    assert not (
        ROOT
        / "services"
        / "api"
        / "netsec_control_plane"
        / "runtime_v3_tool_bridge.py"
    ).exists()
    assert not (ROOT / "configs" / "runtime-v3-tool-migration.yaml").exists()

    production_paths = (
        ROOT
        / "services"
        / "api"
        / "netsec_control_plane"
        / "runtime_v3_execution.py",
        ROOT
        / "services"
        / "api"
        / "netsec_control_plane"
        / "runtime_v3_bundle.py",
        ROOT
        / "configs"
        / "runtime-v3"
        / "environment-profiles.yaml",
    )
    forbidden = (
        "runtime_v3_tool_bridge",
        "runtime-v3-tool-migration",
        "reviewed_tool_packs",
        "reviewed-network",
        "reviewed-web",
        "reviewed-offense",
        "reviewed-credentials",
        "reviewed-host",
        "reviewed-platform",
        "reviewed-analysis",
    )
    violations = {
        token
        for path in production_paths
        for token in forbidden
        if token in path.read_text(encoding="utf-8")
    }
    assert violations == set()


def test_runtime_v3_models_use_native_function_calling_only() -> None:
    paths = (
        ROOT
        / "services"
        / "agent-framework"
        / "netsec_agent_framework"
        / "runtime_v3"
        / "model_runtime.py",
        ROOT
        / "services"
        / "agent-framework"
        / "netsec_agent_framework"
        / "runtime_v3"
        / "model_tools.py",
        ROOT
        / "services"
        / "api"
        / "netsec_control_plane"
        / "runtime_v3_model_runtime.py",
        ROOT
        / "services"
        / "runtime-v3-cli"
        / "netsec_runtime_v3_cli"
        / "portable_model.py",
    )
    forbidden = ("action_shapes", "model_action_protocols", "ACTION_PROTOCOLS")
    violations = {
        token
        for path in paths
        for token in forbidden
        if token in path.read_text(encoding="utf-8")
    }
    assert violations == set()
    kernel = (
        ROOT
        / "services"
        / "agent-framework"
        / "netsec_agent_framework"
        / "runtime_v3"
        / "kernel.py"
    ).read_text(encoding="utf-8")
    assert "return exactly one complete JSON" not in kernel
    model_runtime = (
        ROOT
        / "services"
        / "agent-framework"
        / "netsec_agent_framework"
        / "runtime_v3"
        / "model_runtime.py"
    ).read_text(encoding="utf-8")
    assert "Call exactly one function tool per turn" not in model_runtime
    assert "parallel native tool batches may contain only capability" not in model_runtime
    assert "must be called alone" not in kernel


def test_runtime_v3_has_no_explicit_session_workflow_api() -> None:
    domain_packs = (
        ROOT
        / "services"
        / "agent-framework"
        / "netsec_agent_framework"
        / "runtime_v3"
        / "domain_packs.py"
    ).read_text(encoding="utf-8")

    for token in (
        "exec.session.",
        "web.http.session.",
        "create_http_session",
        "create_process_session",
        "run_process_session",
        "list_process_sessions",
        "close_process_session",
    ):
        assert token not in domain_packs
