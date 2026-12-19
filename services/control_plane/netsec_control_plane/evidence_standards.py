"""The per-class evidence standard, loaded from one data file.

Why a module and not a table in code: the threshold used to live in the host state
machine config, as three profiles with four named classes and a blanket default of
``l4_control`` for everything else -- and it was consumed by the *completion*
path.  That is three deviations at once:

* too coarse: it could not say "this is a horizontal access-control claim and it
  is missing the second identity's view";
* it made L4 a global gate for every unlisted class (including XSS, CSRF,
  access control and information disclosure, which need *less* than a control
  pair);
* it was read by the wrong module.  The standard belongs to the judge; workers
  see only the generic skeleton, and the completion path must read the judge's
  verdict and ``missing`` -- not recompute a depth.

Only ``judgement_ledger`` imports this module (enforced by
``tests/guard/test_evidence_standards_are_judge_only.py``).  It is pure: it
answers "does this set of recorded shapes carry an accepted verdict for this
class, and what would carry it instead" -- it never recognises a vulnerability.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from .class_vocabulary import class_alias
from .shape_vocabulary import is_custom_shape

STANDARDS_SCHEMA_VERSION = "netsec.evidence_standards/1"

_PROJECT_ROOT = Path(__file__).resolve().parents[3]
STANDARDS_PATH = _PROJECT_ROOT / "configs" / "evidence-standards.yaml"


class EvidenceStandardsError(RuntimeError):
    """The threshold table is missing or unreadable.

    Deliberately loud.  A malformed table used to make every class fall back to
    the "unknown class" meta-rule, i.e. the platform would silently enforce
    *nothing*.  A judge whose table cannot be read must say so (the caller
    records ``standards_table_unavailable`` and keeps the claim at
    needs_evidence) instead of quietly publishing whatever it is handed.
    """

#: The platform's weakest shape: "we saw a response".  It is what
#: ``infer_evidence_shape`` returns when a producer declared nothing, so it can
#: never satisfy a standard that asks for a *declared* shape.
DEFAULT_SHAPE = "response_bound"


@dataclass(frozen=True)
class EvidenceStandard:
    """One class's burden of proof (any-of ``required_shapes``)."""

    claim_class: str
    required_shapes: tuple[str, ...] = ()
    not_enough: tuple[str, ...] = ()
    requires_declared_shape: bool = False
    requires_sensitivity_rationale: bool = False
    candidate_only: bool = False
    source: str = ""
    notes: str = ""


@dataclass(frozen=True)
class StandardVerdict:
    """What the standard says about one recorded set of shapes."""

    standard: EvidenceStandard | None = None
    satisfied: bool = True
    needs_declared_shape: bool = False
    needs_sensitivity_rationale: bool = False
    #: True when the class is not in the table at all: the model supplies the
    #: threshold and the platform checks only the generic structure.
    unknown_class: bool = False
    #: True when an unknown class declared a shape the protocol vocabulary does not
    #: know.  "I think so" is not an evidence shape.
    needs_shape_vocabulary: bool = False
    #: True when the row stated its own mechanism (``other:<name>``) and satisfied the
    #: structural checks for it.
    custom_shape_used: bool = False
    #: True when the table itself could not be read (see ``EvidenceStandardsError``).
    table_unavailable: bool = False

    @property
    def accepted_shapes(self) -> tuple[str, ...]:
        return self.standard.required_shapes if self.standard else ()

    @property
    def source(self) -> str:
        return (
            self.standard.source
            if self.standard
            else "generic evidence skeleton (the model proposes the threshold)"
        )


def _tuple_of_strings(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        value = [value]
    return tuple(
        str(item).strip().lower().replace("-", "_")
        for item in (value or ())
        if str(item).strip()
    )


@lru_cache(maxsize=4)
def _load(path_str: str) -> dict[str, Any]:
    path = Path(path_str)
    if not path.exists():
        raise EvidenceStandardsError(f"evidence standards table not found: {path}")
    try:
        import yaml  # local import: the API already depends on PyYAML

        payload = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except Exception as exc:  # noqa: BLE001 - re-raised as the module's own error
        raise EvidenceStandardsError(f"evidence standards table is unreadable: {exc}") from exc
    if not isinstance(payload, Mapping):
        raise EvidenceStandardsError("evidence standards table must be a mapping")
    return dict(payload)


def load_standards() -> Mapping[str, Any]:
    """The parsed table (read-only view; cached per path)."""

    return _load(str(STANDARDS_PATH))


def candidate_only_shapes() -> frozenset[str]:
    return frozenset(_tuple_of_strings(load_standards().get("candidate_only_shapes")))


def standard_for(claim_class: Any) -> EvidenceStandard | None:
    """The standard for a class token, or ``None`` when the table has none."""

    token = class_alias(str(claim_class or "").strip())
    if not token:
        return None
    families = load_standards().get("families") or {}
    raw = families.get(token) if isinstance(families, Mapping) else None
    if not isinstance(raw, Mapping):
        return None
    return EvidenceStandard(
        claim_class=token,
        required_shapes=_tuple_of_strings(raw.get("required_shapes")),
        not_enough=_tuple_of_strings(raw.get("not_enough")),
        requires_declared_shape=bool(raw.get("requires_declared_shape")),
        requires_sensitivity_rationale=bool(raw.get("requires_sensitivity_rationale")),
        candidate_only=bool(raw.get("candidate_only")),
        source=str(raw.get("source") or "").strip(),
        notes=str(raw.get("notes") or "").strip(),
    )


def evaluate(
    *,
    claim_class: Any,
    shapes: Iterable[Any],
    declared_shape: bool,
    has_sensitivity_basis: bool,
    recognized_shapes: Iterable[str] | None = None,
    custom_shape_ok: bool = False,
) -> StandardVerdict:
    """Does this class's standard accept the recorded shapes?

    ``declared_shape`` is False when the only shape on the record is the
    platform's default (``response_bound``): the producer never said what it was
    relying on, which is exactly what the unknown-class meta-rule forbids.
    """

    got = frozenset(_tuple_of_strings(shapes))
    effective_shapes = set(got)
    if "impact_readback" in effective_shapes:
        # A target-origin impact readback is a stronger instance of a normal
        # readback.  Keeping the two lexically unrelated made the Judge accept
        # command injection while the completion projection immediately marked
        # the same verdict insufficient (r33).
        effective_shapes.add("readback")
    try:
        standard = standard_for(claim_class)
    except EvidenceStandardsError:
        # Fail closed *and* loud: the caller records the gap, so nothing is
        # published as accepted on the strength of a table nobody could read.
        return StandardVerdict(satisfied=False, table_unavailable=True)
    if standard is None:
        # Unknown class: the model proposes the threshold; the platform checks
        # the generic structure (target-bound reference + a declared shape) only.
        #
        # "A declared shape" is not enough on its own: the shape has to be one the
        # protocol vocabulary knows.  Measured: ``evaluate(claim_class="made_up_class",
        # shapes=["i_think_so"], declared_shape=True)`` used to return
        # ``satisfied=True`` -- a class nobody can check, satisfied by a shape nobody
        # knows, which is a false positive door rather than model freedom.
        vocabulary = {str(item).strip().lower() for item in (recognized_shapes or ()) if str(item).strip()}
        recognized = got & vocabulary
        # The escape hatch is structural, not lexical: the model may name its own
        # mechanism, and what makes it acceptable is the row (target-bound reference +
        # a name + why it proves this class), which the caller has already checked.
        custom = bool(custom_shape_ok) and any(is_custom_shape(shape) for shape in got)
        return StandardVerdict(
            standard=None,
            satisfied=bool(declared_shape) and (bool(recognized) or custom),
            needs_declared_shape=not declared_shape,
            needs_shape_vocabulary=bool(declared_shape) and not recognized and not custom,
            custom_shape_used=custom,
            unknown_class=True,
        )
    if standard.candidate_only:
        # The class may only ever produce a candidate (E9); the caller decides
        # the status, so report it as unsatisfied for *acceptance*.
        return StandardVerdict(standard=standard, satisfied=False)
    needs_shape = bool(standard.required_shapes) and not (
        effective_shapes & set(standard.required_shapes)
    )
    needs_declared = standard.requires_declared_shape and not declared_shape
    needs_sensitivity = (
        standard.requires_sensitivity_rationale and not has_sensitivity_basis
    )
    return StandardVerdict(
        standard=standard,
        satisfied=not (needs_shape or needs_declared or needs_sensitivity),
        needs_declared_shape=needs_declared,
        needs_sensitivity_rationale=needs_sensitivity,
    )


def all_shape_names() -> Sequence[str]:
    """Every shape the table names (used by a test against the vocabulary)."""

    names: set[str] = set()
    families = load_standards().get("families") or {}
    for raw in (families.values() if isinstance(families, Mapping) else ()):
        if not isinstance(raw, Mapping):
            continue
        names.update(_tuple_of_strings(raw.get("required_shapes")))
        names.update(_tuple_of_strings(raw.get("not_enough")))
    return tuple(sorted(names))
