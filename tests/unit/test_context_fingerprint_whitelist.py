from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.agent_runtime import (  # noqa: E402
    AgentRuntimeContextSection,
    AgentRuntimeContextWindow,
    _context_hash,
)
from netsec_agent_framework.context_chain import (  # noqa: E402
    canonical_context_fingerprint,
)


def _window(**section_overrides) -> AgentRuntimeContextWindow:
    section_values = {
        "section_id": "scope",
        "title": "Scope",
        "source": "operator",
        "priority": "pinned",
        "estimated_tokens": 100,
        "retained": True,
        "reason": "pinned scope",
        "refs": ("scope-1",),
    }
    section_values.update(section_overrides)
    section = AgentRuntimeContextSection(**section_values)
    return AgentRuntimeContextWindow(
        strategy="pinned-hot-retrieved-deferred",
        sections=(section,),
    )


def test_context_fingerprint_ignores_presentation_and_estimates() -> None:
    base = _context_hash(_window())
    presentation_changed = _context_hash(
        _window(
            title="Authorization scope",
            source="web console",
            estimated_tokens=999,
            reason="same identity, new wording",
        )
    )
    token_estimate_changed = _context_hash(
        _window().model_copy(update={"retained_tokens": 4321})
    )

    assert presentation_changed == base
    assert token_estimate_changed == base


def test_context_fingerprint_changes_only_for_identity_inputs() -> None:
    base = _context_hash(_window())

    assert _context_hash(_window(section_id="assets")) != base
    assert _context_hash(_window(priority="hot")) != base
    assert _context_hash(_window(retained=False)) != base
    assert _context_hash(_window(refs=("scope-1", "asset-1"))) != base
    assert (
        _context_hash(
            _window().model_copy(update={"strategy": "compressed"})
        )
        != base
    )


def test_agent_context_fingerprint_ignores_snapshot_timestamps_and_set_order() -> None:
    base = {
        "conversation_memory": {
            "generated_at": "2026-11-08T00:00:00Z",
            "items": [{"memory_id": "m-1", "text": "same content"}],
        },
        "semantic_tags": {"beta", "alpha"},
    }
    rebuilt = {
        "conversation_memory": {
            "generated_at": "2026-11-08T00:00:01Z",
            "items": [{"memory_id": "m-1", "text": "same content"}],
        },
        "semantic_tags": {"alpha", "beta"},
    }
    changed = {
        **rebuilt,
        "conversation_memory": {
            "generated_at": "2026-11-08T00:00:01Z",
            "items": [{"memory_id": "m-1", "text": "different content"}],
        },
    }

    assert canonical_context_fingerprint(base) == canonical_context_fingerprint(rebuilt)
    assert canonical_context_fingerprint(base) != canonical_context_fingerprint(changed)
