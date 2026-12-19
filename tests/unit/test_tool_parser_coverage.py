"""Guards for the tool registry's declared contract.

Two properties are load-bearing and were both asserted only in prose:

* every adapter declares how its output is parsed, so a new adapter cannot
  silently degrade to raw text; and
* capabilities stay visible -- Scope, the risk mode, Policy, the Human Gate and
  the Evidence Judge decide whether something runs, not whether the model can
  see it exists.

The second one is not theoretical: the runtime used to filter tool classes out
of the payload by node, which is the opposite of what this registry declares.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REGISTRY = Path(__file__).resolve().parents[2] / "configs" / "shared" / "tool-registry.yaml"
_TOOL_HEADER = re.compile(r"^\s+-\s+id:\s*(\S+)")


def _tool_blocks(raw: str) -> dict[str, str]:
    """Split the registry into ``{tool_id: block_text}``."""

    blocks: dict[str, list[str]] = {}
    current: str | None = None
    for line in raw.splitlines():
        match = _TOOL_HEADER.match(line)
        if match:
            current = match.group(1)
            blocks[current] = []
        elif current is not None:
            blocks[current].append(line)
    return {name: "\n".join(body) for name, body in blocks.items()}


def test_every_registered_tool_declares_an_output_parser() -> None:
    raw = REGISTRY.read_text(encoding="utf-8")
    blocks = _tool_blocks(raw)

    assert blocks, "the tool registry looks empty; the parser guard is not testing anything"
    missing = sorted(name for name, body in blocks.items() if "output_parser" not in body)

    assert not missing, f"tools without an output_parser: {missing}"


def test_declared_parsers_are_named_not_blank() -> None:
    raw = REGISTRY.read_text(encoding="utf-8")
    values = re.findall(r"^\s*output_parser:\s*(\S*)\s*$", raw, re.M)

    assert values, "no output_parser values found"
    assert all(value.strip() for value in values), "an output_parser is declared but empty"


@pytest.mark.parametrize(
    "declaration",
    (
        "exposure: visible_to_llm",
        "capability_visibility: expose_registered_parameters_to_llm",
        "Capabilities remain visible",
    ),
)
def test_the_registry_keeps_capabilities_visible(declaration: str) -> None:
    raw = REGISTRY.read_text(encoding="utf-8")

    assert declaration in raw
