"""A messy LLM intake payload must not discard the whole interpretation.

Measured defect: a real controlled run reported ``invalid_llm_fallback`` - the
model's intake overlay was merged and validated as one object, so a single
un-coercible value (percentage confidence, bare string instead of a list, a
phase spelling outside the literal set) threw away the model's entire routing
decision and silently used the deterministic fallback.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "agent-framework"))

from netsec_agent_framework.intake_router import _coerce_overlay


def test_unparseable_fields_are_dropped_and_the_rest_is_adopted() -> None:
    overlay, rejected = _coerce_overlay(
        {
            "recommended_start_phase": "web_surface_assessment",
            "recommended_agent_role": "Web_Asset_Intelligence",
            "inferred_intent": "not_a_real_intent",
            "routing_confidence": 83,
            "extracted_ports": ["9100", "not-a-port", 9100],
            "service_hints": "http",
            "route_factors": ["url_target"],
            "requires_scope_confirmation": "true",
            "reasoning_summary": {"unexpected": "dict"},
        }
    )

    assert overlay["recommended_start_phase"] == "web_surface_assessment"
    assert overlay["recommended_agent_role"] == "web_asset_intelligence"
    assert overlay["routing_confidence"] == 0.83
    assert overlay["extracted_ports"] == (9100,)
    assert overlay["service_hints"] == ("http",)
    assert overlay["route_factors"] == ("url_target",)
    assert overlay["requires_scope_confirmation"] is True
    assert isinstance(overlay["reasoning_summary"], str)
    assert rejected == ["inferred_intent"]


def test_unknown_keys_are_ignored_without_being_reported_as_errors() -> None:
    overlay, rejected = _coerce_overlay({"totally_unknown": 1, "routing_confidence": 0.4})
    assert overlay == {"routing_confidence": 0.4}
    assert rejected == []


def test_empty_values_are_dropped_rather_than_breaking_validation() -> None:
    overlay, rejected = _coerce_overlay(
        {"extracted_ports": [], "warnings": ["", "  "], "blockers": None}
    )
    assert overlay == {}
    assert set(rejected) == {"extracted_ports", "warnings"}
