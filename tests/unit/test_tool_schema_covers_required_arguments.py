"""Every argument a command builder requires must be advertised by its schema.

The ffuf_content_discovery defect was not "a wrong flag": the adapter's own
``input_schema`` declared the documentation string as a parameter and never
mentioned ``url_template``, so the model filled the phantom field, the builder
raised "Missing required argument: url_template", and the retry loop could only
repeat the same broken call.  That is a *contract* bug, so it is checked
mechanically for every adapter rather than tool by tool.
"""

from __future__ import annotations

import inspect
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "agent"))

from agent.core import executor as ex  # noqa: E402
from agent.core.tool_registry import ToolRegistry  # noqa: E402


def _builders() -> dict[str, object]:
    source = inspect.getsource(ex.ToolExecutor.__init__)
    pairs = re.findall(r'"([a-z0-9_]+)"\s*:\s*(_[a-zA-Z0-9_]+)', source)
    return {tool_id: getattr(ex, name) for tool_id, name in pairs if hasattr(ex, name)}


def _sample_value(key: str, documented: object) -> object:
    """A plausible value for a schema key, from the key name and its doc text."""

    doc = f"{key} {documented}".lower()
    if "int" in doc:
        return 1
    if "url" in doc:
        return "http://example.test/"
    if "domain" in doc:
        return "example.test"
    if "host" in doc or "target" in doc:
        return "example.test"
    if any(token in doc for token in ("path", "file", "wordlist")):
        return "/usr/share/wordlists/dirb/common.txt"
    if "method" in doc:
        return "GET"
    if "bool" in doc:
        return True
    return "x"


def test_every_builder_renders_from_its_own_schema() -> None:
    registry = ToolRegistry.from_file(str(ROOT / "configs" / "shared" / "tool-registry.yaml"))
    problems: list[str] = []
    checked = 0
    for tool_id, builder in _builders().items():
        try:
            tool = registry.get(tool_id)
        except Exception:  # noqa: BLE001 - unregistered adapter is a separate check
            continue
        schema = tool.input_schema if isinstance(tool.input_schema, dict) else {}
        arguments = {
            key: _sample_value(key, documented)
            for key, documented in schema.items()
            if not isinstance(documented, dict)
        }
        checked += 1
        try:
            builder(tool, arguments)
        except ex.ToolExecutionError as exc:
            missing = re.search(r"Missing required argument: (\w+)", str(exc))
            if missing and missing.group(1) not in schema:
                problems.append(f"{tool_id}: requires {missing.group(1)!r}, schema does not declare it")
        except Exception as exc:  # noqa: BLE001 - any other failure is a real defect too
            problems.append(f"{tool_id}: {type(exc).__name__}: {exc}")
    assert checked >= 40, f"expected to cover the native adapters, only saw {checked}"
    assert problems == [], "; ".join(problems)

