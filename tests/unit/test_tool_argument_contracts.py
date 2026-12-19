"""Guards for tool argument contracts and failure classification.

Two real defects, both found on a recorded run (r4 of the ASM acceptance set):

* ``ffuf_content_discovery`` declared a documentation string (``description``)
  *as if it were an argument* inside its flat ``input_schema``, so the model
  filled that field and omitted the required ``url_template``; the call failed
  with "Missing required argument: url_template" and content discovery -- the
  path/endpoint enumeration the Stage 1 acceptance depends on -- never ran.
* ``_web_failure_class`` mapped ``tool_misuse`` to ``dependency_missing``
  because of a ``"tool" in category`` substring test, so the operator saw
  "dependency missing" for what was actually a wrong argument name.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "web_intel"))
sys.path.insert(0, str(ROOT / "agent"))

import agent.core.executor as executor  # noqa: E402
from agent.core.executor import _apply_tool_defaults, _build_ffuf_content_discovery  # noqa: E402
from agent.core.tool_registry import ToolRegistry  # noqa: E402
from netsec_web_intel_agent.web_surface import (  # noqa: E402
    WebSurfaceCommandFailure,
    WebSurfaceProbeCommand,
    WebSurfaceProbeCommandResult,
    _web_failure_class,
)


def _registry_entries() -> list[dict]:
    document = yaml.safe_load((ROOT / "configs" / "shared" / "tool-registry.yaml").read_text(encoding="utf-8"))
    rows = document.get("tools") if isinstance(document, dict) else document
    return [row for row in (rows or []) if isinstance(row, dict)]


def test_no_flat_input_schema_declares_a_documentation_key_as_an_argument() -> None:
    """Docs belong in ``notes``: a doc string in the argument map becomes a
    phantom parameter the model tries to fill."""

    offenders = []
    for row in _registry_entries():
        schema = row.get("input_schema")
        if not isinstance(schema, dict):
            continue
        is_json_schema = "type" in schema or "properties" in schema
        if not is_json_schema and "description" in schema:
            offenders.append(str(row.get("id") or ""))
    assert offenders == [], f"flat input_schema declares a documentation key: {offenders}"


@pytest.mark.parametrize(
    "arguments",
    [
        {"url_template": "http://t/FUZZ", "wordlist": ["admin"]},
        {"url": "http://t", "wordlist": ["admin"]},
    ],
)
def test_ffuf_content_discovery_renders_for_either_url_form(arguments: dict) -> None:
    tool = ToolRegistry.from_file(str(ROOT / "configs" / "shared" / "tool-registry.yaml")).get("ffuf_content_discovery")
    merged = _apply_tool_defaults(tool, dict(arguments))
    command = _build_ffuf_content_discovery(tool, merged)
    assert command[:2] == ("ffuf", "-u") or command[:2] == ["ffuf", "-u"]
    assert any(str(part).endswith("FUZZ") for part in command)


def test_ffuf_resolves_logical_and_missing_common_wordlists(tmp_path, monkeypatch) -> None:
    default = tmp_path / "common.txt"
    default.write_text("admin\nconfig\n", encoding="utf-8")
    missing_seclists = tmp_path / "seclists" / "common.txt"
    monkeypatch.setattr(executor, "_FFUF_DEFAULT_WORDLIST", str(default))
    monkeypatch.setattr(executor, "_FFUF_COMMON_WORDLIST_CANDIDATES", (str(default), str(missing_seclists)))
    tool = ToolRegistry.from_file(str(ROOT / "configs" / "shared" / "tool-registry.yaml")).get("ffuf_content_discovery")

    for wordlist in ("common", str(missing_seclists)):
        command = _build_ffuf_content_discovery(
            tool,
            _apply_tool_defaults(
                tool,
                {"url_template": "http://t/FUZZ", "wordlist": wordlist},
            ),
        )
        assert command[command.index("-w") + 1] == str(default)
        assert command[command.index("-rate") + 1] == "50"


def test_ffuf_bare_non_alias_is_an_inline_wordlist() -> None:
    tool = ToolRegistry.from_file(str(ROOT / "configs" / "shared" / "tool-registry.yaml")).get("ffuf_content_discovery")
    command = _build_ffuf_content_discovery(
        tool,
        _apply_tool_defaults(
            tool,
            {"url_template": "http://t/FUZZ", "wordlist": "admin"},
        ),
    )
    wordlist = Path(command[command.index("-w") + 1])
    assert wordlist.is_file()
    assert wordlist.read_text(encoding="utf-8").strip() == "admin"


def test_ffuf_honors_max_words_and_extensions(tmp_path, monkeypatch) -> None:
    base = tmp_path / "base.txt"
    base.write_text("\n".join(f"word-{index}" for index in range(10)) + "\n", encoding="utf-8")
    monkeypatch.setattr(executor, "_FFUF_DEFAULT_WORDLIST", str(base))
    monkeypatch.setattr(executor, "_FFUF_COMMON_WORDLIST_CANDIDATES", (str(base),))
    tool = ToolRegistry.from_file(str(ROOT / "configs" / "shared" / "tool-registry.yaml")).get("ffuf_content_discovery")

    command = _build_ffuf_content_discovery(
        tool,
        _apply_tool_defaults(
            tool,
            {
                "url_template": "http://t/FUZZ",
                "wordlist": str(base),
                "max_words": 3,
                "extensions": [".php", "txt"],
            },
        ),
    )
    wordlist = Path(command[command.index("-w") + 1])

    assert wordlist.read_text(encoding="utf-8").splitlines() == [
        "word-0",
        "word-0.php",
        "word-0.txt",
    ]


def test_wrong_argument_name_is_not_reported_as_a_missing_dependency() -> None:
    result = WebSurfaceProbeCommandResult(
        command=WebSurfaceProbeCommand(tool_name="ffuf", asset_id="a1", argv=("ffuf",)),
        exit_code=1,
    )
    failure = WebSurfaceCommandFailure(
        asset_id="a1",
        target="http://t",
        tool_name="ffuf",
        exit_code=1,
        failure_category="tool_misuse",
        failure_reason="missing required argument url_template",
        repair_hint="pass url_template",
    )
    assert _web_failure_class(result=result, failure=failure) == "tool_misuse"


def test_missing_binary_is_still_a_dependency_failure() -> None:
    result = WebSurfaceProbeCommandResult(
        command=WebSurfaceProbeCommand(tool_name="ffuf", asset_id="a1", argv=("ffuf",)),
        exit_code=127,
    )
    failure = WebSurfaceCommandFailure(
        asset_id="a1",
        target="http://t",
        tool_name="ffuf",
        exit_code=127,
        failure_category="binary_missing",
        failure_reason="ffuf not found",
        repair_hint="install ffuf",
    )
    assert _web_failure_class(result=result, failure=failure) == "dependency_missing"
