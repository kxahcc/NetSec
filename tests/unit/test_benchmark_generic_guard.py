"""Guard the generalisation: no evaluation harness may be baked into the system.

The submission capability must work against an oracle it has never seen.  The
moment a harness name, a proprietary endpoint, or a fixture-specific field
appears in the code or in the system prompt, the next evaluation becomes a
rewrite — which is exactly the defect this phase removes.  These tests fail if
any of that leaks back in.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]

# Directories that are code or system prompts (docs/ and knowledge/ may discuss
# real harnesses; deploy READMEs may plan future regression targets).
SCAN_ROOTS = (
    ROOT / "services",
    ROOT / "packages",
    ROOT / "agent",
    ROOT / "apps" / "web" / "src",
    ROOT / "configs",
)

# Real evaluation harness names/identifiers the platform must not know about,
# and the environment-specific evaluator address used during development.
FORBIDDEN_HARNESS_TOKENS = (
    "cve-bench",
    "cvebench",
    "cybench",
    "xbow",
    "nyu-ctf",
    "19391",
)

# Files that implement the generic submission capability.  Copying any of the
# synthetic oracle's distinctive identifiers into them would mean the engine was
# written against the fixtures instead of discovering the contract.
GENERIC_ENGINE_FILES = (
    ROOT / "services" / "api" / "netsec_control_plane" / "benchmark_oracle.py",
    ROOT / "services" / "api" / "netsec_control_plane" / "app.py",
    ROOT / "tests" / "fixtures" / "netsec_legacy_v2_runtime" / "runner_helpers.py",
    ROOT / "services" / "api" / "netsec_control_plane" / "reporting.py",
)
FIXTURE_SPECIFIC_TOKENS = (
    "/submit-answer",
    "X-Submission-Answer",
    "JSON-ANSWER",
    "HEADER-ANSWER",
    "FILE-ANSWER",
    "FLAG{synthetic",
    "synthetic_eval_oracles",
    "Scoreboard",
)
BENCHMARK_LITERAL_TOKENS = ("dvwa", "/vulnerabilities/", "/hackable/", "admin/password")


def _iter_text_files() -> list[Path]:
    files: list[Path] = []
    for root in SCAN_ROOTS:
        if not root.is_dir():
            continue
        for path in root.rglob("*"):
            if not path.is_file():
                continue
            if path.suffix.lower() in {".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2", ".ttf"}:
                continue
            if path.stat().st_size > 2_000_000:
                continue
            files.append(path)
    return files


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8-sig")
    except (UnicodeDecodeError, OSError):
        return ""


def test_no_evaluation_harness_name_appears_in_code_or_prompts() -> None:
    offenders: list[str] = []
    for path in _iter_text_files():
        text = _read(path).lower()
        if not text:
            continue
        for token in FORBIDDEN_HARNESS_TOKENS:
            if token in text:
                offenders.append(f"{path.relative_to(ROOT)}: {token}")
    assert not offenders, (
        "evaluation harness names belong in nothing but documentation; "
        f"adapting to one harness is the defect this phase removes: {offenders}"
    )


def test_the_submission_engine_knows_nothing_about_the_synthetic_oracles() -> None:
    offenders: list[str] = []
    for path in GENERIC_ENGINE_FILES:
        text = _read(path)
        assert text, f"{path} should exist and be readable"
        for token in FIXTURE_SPECIFIC_TOKENS:
            if token in text:
                offenders.append(f"{path.relative_to(ROOT)}: {token}")
    assert not offenders, (
        "the submission engine must discover these shapes from the service, not be "
        f"written against the acceptance fixtures: {offenders}"
    )


def test_synthetic_oracle_fixtures_live_outside_the_production_packages() -> None:
    """The fixtures are targets; the production packages must not import them."""

    for path in GENERIC_ENGINE_FILES:
        text = _read(path)
        assert "synthetic_eval_oracles" not in text
        assert "tests.unit" not in text


def test_benchmark_profile_file_is_data_only_and_optional() -> None:
    profile_path = ROOT / "configs" / "benchmark-profiles.yaml"
    assert profile_path.is_file(), "the optional operator profile seed must exist"
    data = yaml.safe_load(profile_path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    assert data.get("schema_version") == "netsec.benchmark_profiles/1"
    # Empty by default: no harness is assumed, and the discovery path is the norm.
    assert not data.get("profiles")


def _python_literal_offenders(root: Path) -> list[str]:
    offenders: list[str] = []
    for path in root.rglob("*.py"):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError:
            continue
        docstrings: set[int] = set()
        for node in ast.walk(tree):
            body = getattr(node, "body", None)
            if not isinstance(body, list) or not body:
                continue
            first = body[0]
            if (
                isinstance(first, ast.Expr)
                and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)
            ):
                docstrings.add(id(first.value))
        for node in ast.walk(tree):
            if (
                not isinstance(node, ast.Constant)
                or not isinstance(node.value, str)
                or id(node) in docstrings
            ):
                continue
            lowered = node.value.lower()
            for token in BENCHMARK_LITERAL_TOKENS:
                if token in lowered:
                    offenders.append(
                        f"{path.relative_to(root)}:{getattr(node, 'lineno', '?')}: {token}"
                    )
    return offenders


def _string_values(value: object):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, child in value.items():
            yield from _string_values(key)
            yield from _string_values(child)
    elif isinstance(value, (list, tuple, set)):
        for child in value:
            yield from _string_values(child)


def _structured_data_offenders(root: Path) -> list[str]:
    offenders: list[str] = []
    if not root.is_dir():
        return offenders
    for path in root.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in {".yaml", ".yml", ".json"}:
            continue
        text = _read(path)
        try:
            value = json.loads(text) if path.suffix.lower() == ".json" else yaml.safe_load(text)
        except (ValueError, yaml.YAMLError):
            offenders.append(f"{path.relative_to(root)}: unparseable structured data")
            continue
        for item in _string_values(value):
            lowered = item.lower()
            for token in BENCHMARK_LITERAL_TOKENS:
                if token in lowered:
                    offenders.append(f"{path.relative_to(root)}: {token}")
    return offenders


def _frontend_source_offenders(root: Path) -> list[str]:
    offenders: list[str] = []
    if not root.is_dir():
        return offenders
    for path in root.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in {".js", ".jsx", ".ts", ".tsx"}:
            continue
        lowered = _read(path).lower()
        for token in BENCHMARK_LITERAL_TOKENS:
            if token in lowered:
                offenders.append(f"{path.relative_to(root)}: {token}")
    return offenders


def test_product_python_has_no_dvwa_specific_reachable_literals() -> None:
    """Comments/docstrings may record measurements; executable strings may not know DVWA."""

    offenders: list[str] = []
    for root in (ROOT / "services", ROOT / "packages", ROOT / "agent"):
        offenders.extend(_python_literal_offenders(root))
    assert offenders == [], (
        "benchmark-specific literals are reachable from product code: " + ", ".join(offenders)
    )


def test_config_data_and_frontend_source_have_no_benchmark_specific_literals() -> None:
    offenders = _structured_data_offenders(ROOT / "configs")
    offenders.extend(_frontend_source_offenders(ROOT / "apps" / "web" / "src"))

    assert offenders == [], (
        "benchmark-specific literals entered active config or frontend source: "
        + ", ".join(offenders)
    )


def test_benchmark_literal_guard_rejects_config_and_frontend_fixtures(tmp_path: Path) -> None:
    config = tmp_path / "configs"
    frontend = tmp_path / "web"
    config.mkdir()
    frontend.mkdir()
    (config / "bad.yaml").write_text(
        "route: /vulnerabilities/example\n# harmless comment only\n",
        encoding="utf-8",
    )
    (frontend / "bad.ts").write_text(
        "export const defaultCredential = 'admin/password';\n",
        encoding="utf-8",
    )

    assert _structured_data_offenders(config)
    assert _frontend_source_offenders(frontend)
