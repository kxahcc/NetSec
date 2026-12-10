from __future__ import annotations

from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
V3_ROOTS = (
    ROOT / "services" / "agent-framework" / "netsec_agent_framework" / "runtime_v3",
    ROOT / "services" / "api" / "netsec_control_plane" / "runtime_v3_execution.py",
    ROOT / "services" / "api" / "netsec_control_plane" / "runtime_v3_api_models.py",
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
