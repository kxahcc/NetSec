"""Mechanical reachability audit: find capability that exists but cannot be used.

This session repeatedly found the same shape of defect -- something was
implemented but a condition, allow-list, duplicated path or unwired config kept
it from taking effect:

  * a node policy removed tools from the payload instead of deprioritising them
  * a new executor kind was rejected by the safety allow-list
  * URL discovery only ran for one spec kind, so the other was invisible
  * the proposal contract never mentioned the executor field
  * a fan-out off-switch was unreachable because 0 was coerced to the default
  * two next-action resolvers existed and only one was updated
  * two call sites missed a newly required argument (500 at runtime)
  * a volatile prompt field sat in the stable prefix
  * a dead helper's body misrepresented how routing actually composes

Every one of those was found by hand. Hand-finding has a demonstrated error
rate, so this script checks the two cheapest, highest-yield classes
mechanically:

  1. private functions that are defined but never referenced anywhere; and
  2. configuration keys that no code reads.

Read-only. Makes no model calls. Usage::

    python scripts/audit_reachability.py
    python scripts/audit_reachability.py --code-only
    python scripts/audit_reachability.py --config-only
"""

from __future__ import annotations

import argparse
import ast
import re
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Dead-code judgement is scoped to the V2 runtime.  ``agent/core/orchestrator.py``
# and friends are the legacy CLI agent (imported by ``agent/cli.py`` and
# ``agent/ui``), which the V2 control plane does not use; their internal helpers
# being unreferenced is expected and would only add noise here.
V2_RUNTIME_DIRS = (
    ROOT / "services" / "control_plane" / "netsec_control_plane",
    ROOT / "services" / "control_plane" / "netsec_agent_framework",
    ROOT / "services" / "web_intel",
)
# Config reads are counted across every reader, legacy included: a key the old
# CLI still reads is not an unread key.
CONFIG_READER_DIRS = (
    ROOT / "agent",
    ROOT / "packages" / "contracts",
    *V2_RUNTIME_DIRS,
)
SERVICE_DIRS = (
    *V2_RUNTIME_DIRS,
)
SCAN_DIRS = (*SERVICE_DIRS, ROOT / "tests", ROOT / "scripts")
CONFIG_FILES = (ROOT / "configs" / "shared" / "runtime.defaults.yaml", ROOT / "configs" / "shared" / "tool-policy.yaml")

# Names that are legitimately referenced indirectly (framework hooks, dunders,
# pytest fixtures, module re-export tables) and would be noise here.
NAME_ALLOWLIST = re.compile(r"^(__|test_|pytest_)")


def _python_files(directories: tuple[Path, ...]) -> list[Path]:
    files: list[Path] = []
    for directory in directories:
        if directory.exists():
            files.extend(sorted(directory.rglob("*.py")))
    return files


def _defined_private_functions(path: Path) -> list[tuple[str, int]]:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8-sig"))
    except SyntaxError:
        return []
    found: list[tuple[str, int]] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            name = node.name
            if not name.startswith("_") or NAME_ALLOWLIST.match(name):
                continue
            # A decorated function is referenced by its decorator, not by name:
            # FastAPI middleware/handlers and pydantic validators are wired that
            # way, and reporting them as unreferenced would drown the real
            # findings in false positives.
            if node.decorator_list:
                continue
            found.append((name, node.lineno))
    return found


def audit_dead_functions() -> list[str]:
    """Private helpers with no reference outside their own definition."""

    definitions: dict[str, list[tuple[Path, int]]] = defaultdict(list)
    for path in _python_files(SERVICE_DIRS):
        for name, line in _defined_private_functions(path):
            definitions[name].append((path, line))

    all_sources: list[tuple[Path, str]] = []
    for path in _python_files(SCAN_DIRS):
        try:
            all_sources.append((path, path.read_text(encoding="utf-8-sig")))
        except OSError:
            continue

    findings: list[str] = []
    for name, sites in sorted(definitions.items()):
        if len(sites) > 1:
            # Same name in several modules: count the combined references.
            pass
        occurrences = 0
        definition_lines = {(path.resolve(), line) for path, line in sites}
        pattern = re.compile(rf"\b{re.escape(name)}\b")
        for path, text in all_sources:
            for index, line_text in enumerate(text.splitlines(), start=1):
                if not pattern.search(line_text):
                    continue
                if (path.resolve(), index) in definition_lines:
                    continue
                # A bare mention inside a string table (like __all__) still counts
                # as a reference: it means the name is intentionally exported.
                occurrences += 1
        if occurrences == 0:
            for path, line in sites:
                findings.append(f"{path.relative_to(ROOT)}:{line}: {name}() is never referenced")
    return findings


def audit_config_keys() -> list[str]:
    """Leaf keys in the runtime/tool config that no code reads."""

    try:
        import yaml  # noqa: PLC0415 - optional dependency of this audit script
    except Exception:  # noqa: BLE001
        return ["(skipped: PyYAML unavailable)"]

    # Count a read from every legitimate reader, legacy included (see
    # CONFIG_READER_DIRS): a key the CLI orchestrator still consumes is not an
    # unread key.  Searching only SERVICE_DIRS mislabels every nested key that
    # ``agent/core/config.py`` reads (it does ``run_raw.get("max_llm_turns")``,
    # never the dotted ``run.max_llm_turns`` literal) as dead, which drowns the
    # findings that matter.
    code = "\n".join(
        path.read_text(encoding="utf-8-sig")
        for path in _python_files((*CONFIG_READER_DIRS, ROOT / "scripts"))
    )
    findings: list[str] = []
    for config in CONFIG_FILES:
        if not config.exists():
            continue
        try:
            data = yaml.safe_load(config.read_text(encoding="utf-8")) or {}
        except Exception:  # noqa: BLE001 - malformed config is a separate finding
            findings.append(f"{config.relative_to(ROOT)}: could not be parsed")
            continue
        if not isinstance(data, dict):
            continue
        for section, body in data.items():
            if not isinstance(body, dict):
                continue
            for key in body:
                if key.startswith("schema") or key in {"revision", "description"}:
                    continue
                if re.search(rf"\b{re.escape(str(key))}\b", code):
                    continue
                findings.append(f"{config.relative_to(ROOT)}: {section}.{key} is never read by code")
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--code-only", action="store_true")
    parser.add_argument("--config-only", action="store_true")
    args = parser.parse_args()

    dead: list[str] = []
    config: list[str] = []
    if not args.config_only:
        dead = audit_dead_functions()
    if not args.code_only:
        config = audit_config_keys()

    if args.config_only:
        pass
    elif dead:
        print(f"unreferenced private helpers ({len(dead)}):")
        for line in dead:
            print(f"  - {line}")
    else:
        print("unreferenced private helpers: none")
    if config:
        print(f"unread config keys ({len(config)}):")
        for line in config:
            print(f"  - {line}")
    else:
        print("unread config keys: none")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
