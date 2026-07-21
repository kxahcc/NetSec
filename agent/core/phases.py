from __future__ import annotations


PHASE_ORDER: tuple[str, ...] = (
    "target_confirmation",
    "port_discovery",
    "service_enumeration",
    "web_enumeration",
    "vulnerability_hypothesis",
    "validation",
    "rce_confirmation",
    "impact_validation",
    "report",
)

PHASE_ALIASES: dict[str, str] = {
    "attack_surface_confirmation": "validation",
    "attack_surface_confirmation_waiting": "validation",
    "attack_surface_focus": "validation",
    "attack_surface_focus_waiting": "validation",
    "attack_surface_selection": "validation",
    "attack_surface_selection_waiting": "validation",
    "vulnerability_validation": "validation",
    "vuln_validation": "validation",
    "safe_validation": "validation",
    "validation_phase": "validation",
    "exploit_validation": "rce_confirmation",
    "rce_validation": "rce_confirmation",
    "control": "rce_confirmation",
    "control_validation": "rce_confirmation",
    "post_primitive_direction": "rce_confirmation",
    "post_primitive_direction_waiting": "rce_confirmation",
    "post_primitive_operator_direction": "rce_confirmation",
    "post_primitive_operator_direction_waiting": "rce_confirmation",
    "impact": "impact_validation",
    "crash_validation": "impact_validation",
}


def normalize_phase(value: object, *, default: str = "") -> str:
    """Return the canonical Agent phase for model/tool supplied strings."""

    phase = str(value or "").strip().lower().replace("-", "_").replace(" ", "_")
    if not phase:
        return default
    if phase in PHASE_ORDER:
        return phase
    return PHASE_ALIASES.get(phase, default)


def phase_index(value: object) -> int:
    phase = normalize_phase(value)
    try:
        return PHASE_ORDER.index(phase)
    except ValueError:
        return -1
