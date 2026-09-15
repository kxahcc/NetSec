"""Per-turn skill contract: what was required, recommended, loaded, rejected.

Review 06 §4.1 asks for three layers (required / recommended / on-demand).  The
platform must not pick the skills on the model's behalf -- that is the same
mistake as a rule table deciding applicability (review 03 §4.10).  So:

* ``required`` and ``recommended`` are **model-authored**, each recommendation
  carrying the observation it is based on (``basis``); the platform only checks
  shape;
* a rejection must carry a reason; "we did not load it" is otherwise
  indistinguishable from "we never considered it";
* the floor is empty by default.  Where a minimal safety net is genuinely
  needed (a protocol family that always applies), it is declared explicitly and
  shows up as ``decided_by="floor"`` so readers can tell the difference.

Readings: how many recommendations, how many rejections were justified, and
whether a turn produced any contract at all (``zero_contract_turns`` is the
"the mechanism is not wired" alarm).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

SKILL_CONTRACT_SCHEMA_VERSION = "netsec.skill_contract/1"

DECIDED_BY_MODEL = "model"
DECIDED_BY_FLOOR = "floor"

MISSING_RECOMMENDATION_BASIS = "recommendation_basis"
MISSING_REJECTION_REASON = "rejection_reason"


@dataclass(frozen=True)
class SkillRecommendation:
    skill: str
    basis: str = ""
    accepted: bool = False

    @property
    def justified(self) -> bool:
        return bool(self.basis.strip())


@dataclass(frozen=True)
class SkillRejection:
    skill: str
    reason: str = ""

    @property
    def justified(self) -> bool:
        return bool(self.reason.strip())


@dataclass(frozen=True)
class SkillContractRecord:
    task_id: str = ""
    required: tuple[str, ...] = ()
    recommended: tuple[SkillRecommendation, ...] = ()
    loaded: tuple[str, ...] = ()
    rejected: tuple[SkillRejection, ...] = ()
    decided_by: str = DECIDED_BY_MODEL
    missing: tuple[str, ...] = field(default_factory=tuple)

    def to_payload(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "required": list(self.required),
            "recommended": [
                {"skill": item.skill, "basis": item.basis, "accepted": item.accepted}
                for item in self.recommended
            ],
            "loaded": list(self.loaded),
            "rejected": [{"skill": item.skill, "reason": item.reason} for item in self.rejected],
            "decided_by": self.decided_by,
            "missing": list(self.missing),
        }


def _names(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value.strip(),) if value.strip() else ()
    if isinstance(value, Mapping):
        # ``{"name": ...}`` or ``{"skill": ...}`` shaped entries are common.
        for key in ("skill", "skill_name", "name"):
            text = str(value.get(key) or "").strip()
            if text:
                return (text,)
        return ()
    if isinstance(value, (list, tuple)):
        out: list[str] = []
        for item in value:
            out.extend(_names(item))
        return tuple(dict.fromkeys(out))
    return ()


def record_from_turn(
    *,
    task_id: str = "",
    contract: Mapping[str, Any] | None,
    loaded: Sequence[str] = (),
) -> SkillContractRecord | None:
    """Build a record from a turn's ``metadata.skill_contract`` (if any)."""

    if not isinstance(contract, Mapping):
        return None
    required = _names(contract.get("required"))
    recommended_raw = contract.get("recommended") or ()
    recommended: list[SkillRecommendation] = []
    missing: list[str] = []
    if isinstance(recommended_raw, (list, tuple)):
        for item in recommended_raw:
            if isinstance(item, Mapping):
                skill = _names(item)
                basis = str(item.get("basis") or item.get("why") or "").strip()
                accepted = bool(item.get("accepted") or item.get("loaded"))
            else:
                skill = _names(item)
                basis = ""
                accepted = False
            for name in skill:
                entry = SkillRecommendation(skill=name, basis=basis, accepted=accepted)
                if not entry.justified:
                    missing.append(MISSING_RECOMMENDATION_BASIS)
                recommended.append(entry)
    rejected: list[SkillRejection] = []
    for item in (contract.get("rejected") or ()):
        if isinstance(item, Mapping):
            skill = _names(item)
            reason = str(item.get("reason") or item.get("why") or "").strip()
        else:
            skill = _names(item)
            reason = ""
        for name in skill:
            entry = SkillRejection(skill=name, reason=reason)
            if not entry.justified:
                missing.append(MISSING_REJECTION_REASON)
            rejected.append(entry)
    loaded_names = tuple(dict.fromkeys([*_names(contract.get("loaded")), *loaded]))
    return SkillContractRecord(
        task_id=task_id,
        required=required,
        recommended=tuple(recommended),
        loaded=loaded_names,
        rejected=tuple(rejected),
        decided_by=str(contract.get("decided_by") or DECIDED_BY_MODEL).strip().lower()
        if str(contract.get("decided_by") or "").strip()
        else DECIDED_BY_MODEL,
        missing=tuple(dict.fromkeys(missing)),
    )


def summarize_skill_contracts(records: Iterable[SkillContractRecord]) -> dict[str, Any]:
    """The readings that show whether the three layers are actually in use."""

    rows = list(records)
    recommended = [item for row in rows for item in row.recommended]
    rejected = [item for row in rows for item in row.rejected]
    return {
        "schema_version": SKILL_CONTRACT_SCHEMA_VERSION,
        "contract_turn_count": len(rows),
        "required_skill_count": sum(len(row.required) for row in rows),
        "recommended_skill_count": len(recommended),
        "recommended_with_basis_ratio": (
            round(sum(1 for item in recommended if item.justified) / len(recommended), 4)
            if recommended
            else 1.0
        ),
        "rejected_skill_count": len(rejected),
        "rejected_with_reason_ratio": (
            round(sum(1 for item in rejected if item.justified) / len(rejected), 4)
            if rejected
            else 1.0
        ),
        "loaded_skill_count": sum(len(row.loaded) for row in rows),
        "zero_contract_turns": not rows,
    }
