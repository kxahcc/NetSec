"""The single judgement ledger (design reviews 01/02).

One authoritative record per claim (``channel + class``), shared by the
report, the graph and the UI.  Three rules make it different from the
per-node projections it replaces:

* **Only recorded platform facts produce a record.**  A model's ``confirmed``
  prose is an input, not a verdict; the record keeps the status the platform
  actually wrote (post independent-verification) together with its reason and
  the structured ``missing`` list.
* **Depth comes from the shape of the evidence**, never from a reference name.
  ``readback``/``callback``/``state_change_readback`` are impact-grade, a
  ``differential`` pair or a ``cross_identity`` comparison is control-grade,
  and a bare bound response is only observational.  Renaming a reference cannot
  change a verdict, which is what the rename-invariance test pins down.
* **Terminal states are four, and three of them are not "refuted".**  Only a
  reproducible counterexample may be recorded as ``refuted``; "we tried and did
  not reproduce it" is ``inconclusive``; "we never tried" is
  ``not_attempted`` with a reason.

The module is I/O free: callers pass the event payloads they already hold, so
the report, the graph and the console cannot disagree with the events.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Iterable, Mapping, Sequence

from pydantic import BaseModel, ConfigDict, Field

from .claim_registry import (
    UNCLASSIFIED,
    channel_registrations,
    declared_claim_facts,
    declared_verdicts,
    is_registration_source,
    registration_source,
    split_channel_label,
    verdict_category,
    verdict_evidence_refs,
)
#: The class vocabulary lives in ``class_vocabulary`` -- one table, one place
#:.  ``is_vulnerability_class`` is re-exported because the
#: ledger is the module most consumers already import it from; a second list
#: somewhere else is how "one class silently stops confirming" starts.
from .class_vocabulary import (  # noqa: F401 - is_vulnerability_class re-exported
    CLASS_ALIASES,
    VULNERABILITY_CLASS_VOCABULARY,
    class_alias,
    is_surface_category,
    is_vulnerability_class,
    normalize_class_token,
)
# The narrowing criterion lives with the record it judges, so the ledger
#: summary and the report cannot derive two different values for one run.
from .applicability import narrowing_justified
from .class_coverage import normalize_class_name
from .shape_vocabulary import EVIDENCE_SHAPE_NAMES
from .shape_vocabulary import custom_shape_name
# the per-class burden of proof.  This module is the
#: standard's only reader -- the guard ``test_evidence_standards_are_judge_only``
#: fails the build if any other product module imports it.
from .evidence_standards import (
    DEFAULT_SHAPE as DEFAULT_EVIDENCE_SHAPE,
    EvidenceStandardsError,
    evaluate as evaluate_evidence_standard,
    standard_for,
)


def _strings(value: Any) -> tuple[str, ...]:
    """A list-of-strings field, read the same way everywhere in this module.

    A field the contract says is a list is written as a list *or* as one sentence, and
    iterating the sentence turns it into its characters: measured on the first full
    acceptance run, the operator read ``missing=A,b,o,u,n,d,c,r,t,a,i,l,...`` because a
    whole English sentence had been filed under ``missing``.  One string is one entry.
    """

    if isinstance(value, str):
        value = [value]
    if isinstance(value, (bytes, bytearray)) or value is None:
        return ()
    try:
        entries = list(value)
    except TypeError:
        entries = [value]
    return tuple(str(entry).strip() for entry in entries if str(entry).strip())

LEDGER_SCHEMA_VERSION = "netsec.judgement_ledger/1"

#: Event type for explicitly recorded judgements (new writers).  Historical
#: runs are derived from the turn payloads they already wrote, so the ledger is
#: useful before any producer is migrated.
JUDGEMENT_LEDGER_EVENT_TYPE = "agent_runtime.evidence_judgement_recorded"

# Terminal states.
STATUS_ACCEPTED = "accepted"
STATUS_NEEDS_EVIDENCE = "needs_evidence"
STATUS_REFUTED = "refuted"
STATUS_INCONCLUSIVE = "inconclusive"
STATUS_NOT_ATTEMPTED = "not_attempted"

TERMINAL_STATUSES: tuple[str, ...] = (
    STATUS_ACCEPTED,
    STATUS_NEEDS_EVIDENCE,
    STATUS_REFUTED,
    STATUS_INCONCLUSIVE,
    STATUS_NOT_ATTEMPTED,
)

# Depth names (kept vocabulary-compatible with the existing stage ladder).
DEPTH_EVIDENCE_ONLY = "evidence_only"
DEPTH_L3 = "l3"
DEPTH_COMMAND = "command"
DEPTH_L4 = "l4"
DEPTH_L5 = "l5"

DEPTH_ORDER: dict[str, int] = {
    DEPTH_EVIDENCE_ONLY: 0,
    DEPTH_L3: 1,
    DEPTH_COMMAND: 2,
    DEPTH_L4: 3,
    DEPTH_L5: 4,
}

# Structured "what is missing" vocabulary (review 01 section 4.1).
MISSING_TARGET_BOUND_REF = "target_bound_ref"
MISSING_BASELINE_PAIR = "baseline_pair"
MISSING_AUTHENTICATED_VARIANT = "authenticated_variant"
MISSING_COUNTER_IDENTITY = "counter_identity"
MISSING_CANARY_REGISTRATION = "canary_registration"
MISSING_RAW_ARTIFACT = "raw_artifact"
MISSING_INPUT_POINT = "input_point"
MISSING_STATE_CHANGE_READBACK = "state_change_readback"
MISSING_SENSITIVITY_RATIONALE = "sensitivity_rationale"
MISSING_IDENTITY_PAIR = "identity_pair"
# the platform filed this row without a class.  Written into ``missing`` so
#: the substitution is an explicit state instead of an empty field nobody can count.
MISSING_CLASS_UNSTATED = "class_unstated"
# the row states a verdict but no reason.  Like ``class_unstated`` this is a
#: countable gap, not a change of verdict -- it exists so "why did the judge decide
# this?" is not an empty field nobody can see (r21: 88 of 175 judgement rows).
MISSING_REASON_UNSTATED = "reason_unstated"
MISSING_WRITE_FORBIDDEN = "write_forbidden"
# F91 (2026-09-17 external review): the class's own burden of proof
# (``configs/evidence-standards.yaml``, review 02 §3) is not met by the shapes
#: the judgement cites.  A named, countable gap -- never a refusal to publish:
#: the claim stays a candidate.
MISSING_INSUFFICIENT_SHAPE = "insufficient_evidence_shape"
#: The producer relied on the platform's default shape (``response_bound``)
#: without declaring what actually carries the verdict.  Used for classes the
# table deliberately leaves to the model.
MISSING_EVIDENCE_SHAPE_UNSTATED = "evidence_shape_unstated"
MISSING_EVIDENCE_SHAPE_UNRECOGNIZED = "evidence_shape_unrecognized"
# the threshold table itself could not be read.  Fail closed *and* loud --
#: the claim stays at needs_evidence and the gap is named, so a broken table can
#: never be mistaken for "every class meets its standard".
MISSING_STANDARDS_UNAVAILABLE = "standards_table_unavailable"
MISSING_AUTHORIZATION = "authorization"
MISSING_BUDGET = "budget"
MISSING_NO_CAPABILITY = "no_capability"
MISSING_COUNTEREXAMPLE = "counterexample"
MISSING_PLATFORM_JUDGEMENT = "platform_judgement"

MISSING_VOCABULARY: tuple[str, ...] = (
    MISSING_TARGET_BOUND_REF,
    MISSING_BASELINE_PAIR,
    MISSING_AUTHENTICATED_VARIANT,
    MISSING_COUNTER_IDENTITY,
    MISSING_CANARY_REGISTRATION,
    MISSING_RAW_ARTIFACT,
    MISSING_INPUT_POINT,
    MISSING_STATE_CHANGE_READBACK,
    MISSING_SENSITIVITY_RATIONALE,
    MISSING_IDENTITY_PAIR,
    MISSING_WRITE_FORBIDDEN,
    MISSING_AUTHORIZATION,
    MISSING_BUDGET,
    MISSING_NO_CAPABILITY,
    MISSING_COUNTEREXAMPLE,
    MISSING_PLATFORM_JUDGEMENT,
)

# What kind of claim a record is about (design review 07: findings and
#: observations must never share a count).
#:
#: * ``finding``      -- "this target has vulnerability class X here";
#: * ``observation``  -- a fact about the surface ("it is reachable", "it runs
#:                       technology T", "version V is plausible");
#: * ``coverage``     -- "this endpoint/input point/class was (not) tested".
CLAIM_KIND_FINDING = "finding"
CLAIM_KIND_OBSERVATION = "observation"
CLAIM_KIND_COVERAGE = "coverage"
CLAIM_KINDS: tuple[str, ...] = (
    CLAIM_KIND_FINDING,
    CLAIM_KIND_OBSERVATION,
    CLAIM_KIND_COVERAGE,
)

#: Structured fields that make a claim a *finding* claim.  Two tiers, mirroring
#: ``claim_registry``'s rule so "the channel's class" and "is this a finding" can
# never drift apart (review 02 §1.1 -- one vocabulary, one source):
#:
#: * class-naming by construction -- a producer that writes ``category`` /
#:   ``vulnerability_type`` / ``candidate_type`` is naming a class, so our word
# list must not be the gate (r15: ``information_disclosure`` candidates were
#:   registered ``unclassified`` for exactly that reason);
#: * surface descriptors -- ``channel_type`` / ``family`` usually say
#:   "query_param", "login-interface / auth", so they only count when the token
#:   really names a class.
_CLASS_NAMING_KEYS = (
    "category",
    "vulnerability_class",
    "class",
    "vulnerability_type",
    "candidate_type",
    "type",
    "cwe",
)
_SURFACE_KIND_KEYS = ("channel_type", "family")

#: Shapes that describe the surface rather than a vulnerability.
_OBSERVATION_SHAPES = frozenset({"version_association", "response_bound"})

#: Evidence shape -> (depth, verifier).  Nothing here mentions a target, a
#: module or a response string: only "who initiated it, is there a comparison,
#: is there a unique read-back".
#: Shape -> (depth, verifier).  The *names* come from ``shape_vocabulary`` -- one list for
#: the prompt and the judge -- and this map adds what each one requires.  ``timing`` and
#: ``impact_readback`` were in the vocabulary the model was given but missing here, so a
# worker that used them was downgraded for following instructions.
_SHAPE_REQUIREMENTS: dict[str, tuple[str, str]] = {
    "readback": (DEPTH_L5, "artifact_recheck"),
    "callback": (DEPTH_L5, "canary"),
    "state_change_readback": (DEPTH_L5, "differential"),
    "browser_execution": (DEPTH_L5, "artifact_recheck"),
    "credential_accepted": (DEPTH_L5, "differential"),
    "session_cookie_script_access": (DEPTH_L5, "artifact_recheck"),
    "session_replay_success": (DEPTH_L5, "differential"),
    "session_fixation_signal": (DEPTH_L5, "differential"),
    "session_identifier_sequence_observation": (DEPTH_L5, "artifact_recheck"),
    "impact_readback": (DEPTH_L5, "artifact_recheck"),
    "cross_identity": (DEPTH_L4, "counter_identity"),
    "differential": (DEPTH_L4, "differential"),
    "unauthenticated_reachable": (DEPTH_L4, "artifact_recheck"),
    "timing": (DEPTH_L4, "differential"),
    "response_bound": (DEPTH_L3, "artifact_recheck"),
    "version_association": (DEPTH_L3, ""),
}

#: The judge-side view of the one list.  A vocabulary name with no requirement entry (or a
#: requirement with no vocabulary name) is a defect, and it fails here rather than at
#: judgement time.
_MISSING_REQUIREMENTS = sorted(set(EVIDENCE_SHAPE_NAMES) - set(_SHAPE_REQUIREMENTS))
if _MISSING_REQUIREMENTS:  # pragma: no cover - import-time contract
    raise RuntimeError(f"evidence shapes without a requirement: {_MISSING_REQUIREMENTS}")
_EXTRA_REQUIREMENTS = sorted(set(_SHAPE_REQUIREMENTS) - set(EVIDENCE_SHAPE_NAMES))
if _EXTRA_REQUIREMENTS:  # pragma: no cover - import-time contract
    raise RuntimeError(f"shape requirements without a vocabulary name: {_EXTRA_REQUIREMENTS}")

EVIDENCE_SHAPES: dict[str, tuple[str, str]] = dict(_SHAPE_REQUIREMENTS)

#: Model vocabulary -> ledger status.  ``rejected``/``not_confirmed`` are *not*
#: refutations: without a reproducible counterexample they are inconclusive.
_STATUS_ALIASES: dict[str, str] = {
    "accepted": STATUS_ACCEPTED,
    "accepted_with_evidence": STATUS_ACCEPTED,
    "confirmed": STATUS_ACCEPTED,
    "validated": STATUS_ACCEPTED,
    "verified": STATUS_ACCEPTED,
    "needs_evidence": STATUS_NEEDS_EVIDENCE,
    "insufficient": STATUS_NEEDS_EVIDENCE,
    "insufficient_evidence": STATUS_NEEDS_EVIDENCE,
    "unresolved": STATUS_NEEDS_EVIDENCE,
    "deferred": STATUS_NEEDS_EVIDENCE,
    "refuted": STATUS_REFUTED,
    "rejected": STATUS_INCONCLUSIVE,
    "not_confirmed": STATUS_INCONCLUSIVE,
    "inconclusive": STATUS_INCONCLUSIVE,
    "not_attempted": STATUS_NOT_ATTEMPTED,
    "untried": STATUS_NOT_ATTEMPTED,
}

_ACCEPTED_ALIASES = frozenset(
    key for key, value in _STATUS_ALIASES.items() if value == STATUS_ACCEPTED
)

#: Evidence-reference fields a judgement may use.
#: ``evidence`` is the model's spelling; ``evidence_ref*`` ours.  A judgement a
#: producer wrote with the model's vocabulary must resolve to the same refs
# (r19: 88 verdict rows cited ``evidence`` and the ledger saw none of them).
_REF_KEYS = (
    "evidence_id",
    "evidence_ref_id",
    "evidence_ref",
    "ref",
    "evidence",
)

#: Keys that carry an explicit evidence shape when a producer supplies one.
_SHAPE_KEYS = ("evidence_shape", "evidence_kind", "shape")


def _coerce_status(raw: Any) -> str:
    """Map whatever the producer wrote onto one of the four terminal states."""

    text = str(raw or "").strip().lower()
    if text in _STATUS_ALIASES:
        return _STATUS_ALIASES[text]
    if text.startswith("accept") or text.startswith("confirm") or text.startswith("validat"):
        return STATUS_ACCEPTED
    if text.startswith("need") or "insufficient" in text:
        return STATUS_NEEDS_EVIDENCE
    if text.startswith("refut"):
        return STATUS_REFUTED
    if text.startswith("not_attempt") or text.startswith("untried"):
        return STATUS_NOT_ATTEMPTED
    return STATUS_INCONCLUSIVE


def _refs_of(item: Mapping[str, Any]) -> tuple[str, ...]:
    refs: list[str] = []
    # ``evidence`` may be a comma/space separated string, so it goes through the
    # shared splitter rather than the "one scalar = one ref" path.
    refs.extend(verdict_evidence_refs(item))
    for key in ("evidence_refs", "evidence_ids", "artifact_refs"):
        value = item.get(key)
        if isinstance(value, (list, tuple)):
            refs.extend(str(entry).strip() for entry in value if str(entry).strip())
    return tuple(dict.fromkeys(refs))


def _has_structured_basis(item: Mapping[str, Any], keys: Sequence[str]) -> bool:
    """True when any of ``keys`` carries a non-empty value (str / list / tuple).

    Structural only: the platform never reads *what* the model wrote, just that
    it recorded a basis at all (F91, review 02 §1.1 -- the platform does not
    judge the model's prose).
    """

    for key in keys:
        value = item.get(key)
        if isinstance(value, str) and value.strip():
            return True
        if isinstance(value, (list, tuple)) and any(str(entry).strip() for entry in value):
            return True
    return False


def _basis_passthrough(item: Mapping[str, Any]) -> list[str]:
    """The sensitivity/exposure basis a producer recorded, as a list of strings."""

    for key in ("sensitivity_basis", "sensitivity", "sensitivity_reason", "basis"):
        value = item.get(key)
        if isinstance(value, str) and value.strip():
            return [value.strip()]
        if isinstance(value, (list, tuple)):
            entries = [str(entry).strip() for entry in value if str(entry).strip()]
            if entries:
                return entries
    return []


def infer_evidence_shape(item: Mapping[str, Any]) -> str:
    """Infer the evidence shape from structured facts only."""

    shapes = infer_evidence_shapes(item)
    return shapes[0] if shapes else "response_bound"


def _declared_shape_tokens(item: Mapping[str, Any]) -> tuple[str, ...]:
    """Shape tokens a producer declared, preserving free-text descriptors."""

    tokens: list[str] = []
    for key in (*_SHAPE_KEYS, "evidence_shapes"):
        value = item.get(key)
        values = value if isinstance(value, (list, tuple, set)) else (value,)
        tokens.extend(
            str(entry).strip()
            for entry in values
            if str(entry or "").strip()
        )
    normalized: list[str] = []
    for token in tokens:
        lowered = token.lower().strip().replace("-", "_").replace(" ", "_")
        if lowered not in normalized:
            normalized.append(lowered)
    return tuple(normalized)


def infer_evidence_shapes(item: Mapping[str, Any]) -> tuple[str, ...]:
    """Map a producer's declared evidence shape(s) onto the judge vocabulary.

    New producers emit one canonical token.  Historical turn writers sometimes
    put a descriptive sentence in the same field; when that description names a
    structural mechanism, retain that mechanism instead of replacing the whole
    declaration with the weakest ``response_bound`` default.
    """

    found: list[str] = []
    semantic_markers: tuple[tuple[str, tuple[str, ...]], ...] = (
        ("state_change_readback", ("state change readback", "state_change_readback")),
        ("impact_readback", ("impact readback", "impact_readback")),
        ("cross_identity", ("cross identity", "cross_identity", "second identity")),
        ("browser_execution", ("browser execution", "browser_execution", "javascript executed")),
        ("credential_accepted", ("credential accepted", "credential_accepted", "login succeeded")),
        ("session_cookie_script_access", (
            "session_cookie_script_access",
            "script readable session cookie",
            "javascript read the target session cookie",
        )),
        ("session_replay_success", (
            "session_replay_success",
            "session replay succeeded",
            "replayed session",
        )),
        ("session_fixation_signal", (
            "session_fixation_signal",
            "session fixation",
            "preseeded session",
        )),
        ("session_identifier_sequence_observation", (
            "session_identifier_sequence_observation",
            "session identifier sequence",
            "predictable session identifier sequence",
        )),
        ("unauthenticated_reachable", (
            "unauthenticated",
            "unauthenticated_reachable",
            "pre auth",
            "pre-auth",
            "without authentication",
            "anonymous request",
            "anonymous 200",
            "anonymous access",
        )),
        ("readback", (
            "readback",
            "read back",
            "read-back",
            "returned backend row",
            "extracted backend row",
            "exposing configuration",
            "exposes configuration",
            "page exposing",
            "content markers",
            "source content",
            "file content",
        )),
        ("differential", (
            "differential",
            "baseline",
            "payload versus baseline",
            "paired control",
            "paired anonymous",
            "comparison control",
        )),
        ("callback", ("callback", "out of band interaction", "oob interaction")),
        ("timing", ("timing", "time based response", "time-based response")),
        ("version_association", ("version association", "version_association", "fingerprint match")),
        ("response_bound", ("response_bound", "response bound", "status and body")),
    )
    for token in _declared_shape_tokens(item):
        exact = token.replace("-", "_")
        custom = custom_shape_name(token)
        if custom:
            candidate = f"other:{custom}"
        elif exact in EVIDENCE_SHAPES:
            candidate = exact
        else:
            candidate = ""
            searchable = token.replace("_", " ")
            for shape, markers in semantic_markers:
                if any(marker.replace("_", " ") in searchable for marker in markers):
                    candidate = shape
                    break
        if candidate and candidate not in found:
            found.append(candidate)
    claim_class = class_alias(
        item.get("claim_class")
        or item.get("category")
        or item.get("class")
        or ""
    )
    semantic_text = " ".join(
        str(item.get(key) or "")
        for key in ("reason", "claim", "summary", "proof")
    ).casefold()
    if claim_class == "command_injection" and any(
        marker in semantic_text
        for marker in ("uid=", "www-data", "command output", "ping output")
    ):
        # A command-injection differential is only meaningful because the
        # injected response contains a command-output readback.  r52's Host
        # Judge accepted exactly that pair, but declared only "differential";
        # the canonical ledger then downgraded the accepted finding to
        # needs_evidence even though uid=33(www-data) was quoted in its reason.
        if "readback" not in found:
            found.append("readback")
    if not found:
        fallback = _legacy_infer_evidence_shape(item)
        declared = _declared_shape_tokens(item)
        if fallback != "response_bound" or not declared:
            found.append(fallback)
    priority = {
        shape: index
        for index, shape in enumerate(
            (
                "readback",
                "state_change_readback",
                "impact_readback",
                "differential",
                "callback",
                "browser_execution",
                "cross_identity",
                "credential_accepted",
                "session_cookie_script_access",
                "session_replay_success",
                "session_fixation_signal",
                "session_identifier_sequence_observation",
                "timing",
                "unauthenticated_reachable",
                "response_bound",
                "version_association",
            )
        )
    }
    found.sort(key=lambda shape: (priority.get(shape, 100), shape))
    return tuple(found)


def _legacy_infer_evidence_shape(item: Mapping[str, Any]) -> str:
    """Read one canonical shape from the declarative fallback fields."""

    for key in _SHAPE_KEYS:
        value = str(item.get(key) or "").strip().lower()
        if value in EVIDENCE_SHAPES:
            return value
    if str(item.get("canary_id") or "").strip():
        return "callback"
    if str(item.get("browser_event") or item.get("browser_execution") or "").strip():
        return "browser_execution"
    if str(item.get("counter_identity") or item.get("identity_pair") or "").strip():
        return "cross_identity"
    diff = item.get("diff")
    if isinstance(diff, Mapping) and (
        diff.get("baseline_artifact_uri") or diff.get("candidate_artifact_uri")
    ):
        return "differential"
    if item.get("readback") or item.get("unique_marker") or item.get("state_change"):
        return "state_change_readback" if item.get("state_change") else "readback"
    if str(item.get("unauthenticated") or "").strip():
        return "unauthenticated_reachable"
    if str(item.get("version_only") or "").strip():
        return "version_association"
    return "response_bound"


def depth_for_shapes(shapes: Iterable[str]) -> str:
    """Strongest depth reachable by the given evidence shapes."""

    best = DEPTH_EVIDENCE_ONLY
    for shape in shapes:
        depth = EVIDENCE_SHAPES.get(str(shape).strip().lower(), (DEPTH_EVIDENCE_ONLY, ""))[0]
        if DEPTH_ORDER.get(depth, 0) > DEPTH_ORDER.get(best, 0):
            best = depth
    return best


def infer_claim_kind(
    item: Mapping[str, Any],
    *,
    shape: str = "",
    declared_class: str = "",
) -> str:
    """Classify a claim as finding / observation / coverage from structure only.

    The default is ``observation``: a claim is only treated as a *finding* when
    it carries a class signal or the channel it names already declared one, so a
    weak producer can never inflate the findings count -- the same reason the
    report keeps observations in their own section.

    ``declared_class`` is the class the *registration* of the same claim id
    declared.  A verdict that names the channel ("``wo-1`` is accepted, here is
    the evidence ref") does not have to restate the class: identity is one space,
    and the class travels with it.
    """

    claim_identity = str(
        item.get("claim_id")
        or item.get("channel_id")
        or item.get("id")
        or ""
    ).strip().lower()
    if claim_identity.endswith(":target_review"):
        # ``target_review`` is the coverage container that proves the Agent
        # reviewed the target.  It may cite a concrete disclosure as its reason,
        # but it is not itself a second finding and must not be counted as one.
        return CLAIM_KIND_COVERAGE
    explicit = str(item.get("claim_kind") or item.get("kind") or "").strip().lower()
    if explicit in {"hypothesis", "vulnerability", "finding_claim"}:
        explicit = CLAIM_KIND_FINDING
    # Reachability is an observation shape even when a producer attached the
    # broad ``auth`` label; it says the page answered, not that a credential
    # boundary was crossed.  Other classes (notably information disclosure) use
    # this shape as one input to their own evidence gate and must keep running
    # through it.
    declared_token = normalize_class_token(
        declared_class or item.get("category") or item.get("class")
    )
    if shape == "unauthenticated_reachable" and declared_token == "auth":
        return CLAIM_KIND_OBSERVATION
    if explicit in CLAIM_KINDS:
        declared_token = normalize_class_token(declared_class)
        if (
            explicit == CLAIM_KIND_OBSERVATION
            and declared_token
            and is_vulnerability_class(declared_token)
            and shape not in _OBSERVATION_SHAPES
        ):
            return CLAIM_KIND_FINDING
        if explicit == CLAIM_KIND_FINDING and is_surface_category(declared_token):
            return CLAIM_KIND_OBSERVATION
        return explicit
    if str(item.get("coverage_unit") or "").strip() or explicit == "coverage":
        return CLAIM_KIND_COVERAGE
    # F71 (r22, 2026-09-17): a *surface pseudo-class* settles the kind before
    # anything else.  "login_interface" (the login page answered 200) was filed
    # as a confirmed finding because the token was unknown to the platform and
    # the row carried a finding_id -- the same bytes prove a page exists, not
    # that it is vulnerable.  This consults the platform's own generic surface
    # vocabulary only; it never guesses from a target's name.
    for key in _CLASS_NAMING_KEYS:
        if is_surface_category(item.get(key)):
            return CLAIM_KIND_OBSERVATION
    for key in _CLASS_NAMING_KEYS:
        token = normalize_class_token(item.get(key))
        # ``unclassified``/``technology``/``endpoint``… are surface facts, not a
        # class; anything else the producer wrote here is a declared class.
        if token and not is_surface_category(token):
            return CLAIM_KIND_FINDING
    for key in _SURFACE_KIND_KEYS:
        token = normalize_class_token(item.get(key))
        if token and is_vulnerability_class(token):
            return CLAIM_KIND_FINDING
    if str(item.get("finding_id") or "").strip():
        return CLAIM_KIND_FINDING
    declared = normalize_class_token(declared_class)
    if declared and not is_surface_category(declared):
        return CLAIM_KIND_FINDING
    if str(item.get("hypothesis_id") or "").strip():
        return CLAIM_KIND_FINDING
    if shape in _OBSERVATION_SHAPES:
        return CLAIM_KIND_OBSERVATION
    if str(item.get("information_source") or "").strip().lower() in {"knowledge", "observation"}:
        return CLAIM_KIND_OBSERVATION
    return CLAIM_KIND_OBSERVATION


def verifiers_for_shapes(shapes: Iterable[str]) -> tuple[str, ...]:
    found = [
        EVIDENCE_SHAPES[str(shape).strip().lower()][1]
        for shape in shapes
        if str(shape).strip().lower() in EVIDENCE_SHAPES
    ]
    return tuple(dict.fromkeys(item for item in found if item))


def _counterexample_of(item: Mapping[str, Any]) -> dict[str, Any] | None:
    """The counterexample a refuted verdict rests on, in a shape the ledger keeps.

    Producers write it as a sentence ("without the payload the same page renders");
    the disposition ledger needs something it can re-open, so a sentence is kept under
    ``description`` and a mapping is kept as written.  An empty answer stays ``None``:
    the ledger's rule is that a refutation without one is inconclusive, and a blank
    dict must not sneak past it.
    """

    for key in ("counterexample", "reproducible_counterexample", "falsified_by"):
        value = item.get(key)
        if not counterexample_is_reproducible(value):
            continue
        if isinstance(value, Mapping):
            return dict(value)
        if isinstance(value, (list, tuple)):
            text = "; ".join(str(entry).strip() for entry in value if str(entry).strip())
            return {"description": text[:600]}
        if isinstance(value, str):
            return {"description": value.strip()[:600]}
    return None


def _has_counterexample(item: Mapping[str, Any]) -> bool:
    for key in ("counterexample", "reproducible_counterexample", "falsified_by"):
        value = item.get(key)
        if counterexample_is_reproducible(value):
            return True
    return False


def counterexample_is_reproducible(value: Any) -> bool:
    """Whether a refutation names an observable experiment, not an evidence gap.

    ``refuted`` means the hypothesis was falsified.  "No differential was
    captured", "the attempt failed before validation" and "no error appeared"
    are missing-evidence statements and must remain ``inconclusive``.
    """

    if isinstance(value, Mapping):
        if value.get("reproducible") is False or value.get("falsified") is False:
            return False
        structured = {
            "evidence_ref",
            "evidence_refs",
            "artifact",
            "artifacts",
            "artifact_uri",
            "baseline",
            "baseline_ref",
            "control",
            "control_ref",
            "observed_result",
            "result",
            "steps",
            "command",
            "request",
        }
        if structured.intersection(value):
            return True
        value = value.get("description") or value.get("reason") or value.get("summary")
    if isinstance(value, (list, tuple)):
        value = "; ".join(str(entry).strip() for entry in value if str(entry).strip())
    text = str(value or "").strip().lower()
    if not text:
        return False
    positive = (
        "baseline response is identical without",
        "same response without",
        "both requests returned",
        "control request returned",
        "without the payload",
        "already public",
        "reproduced",
        "reproducible",
        "ruled out",
    )
    if any(marker in text for marker in positive):
        return True
    missing = (
        "no differential",
        "no response-bound differential",
        "no control response",
        "no browser execution",
        "no html",
        "no request",
        "no bypass payload",
        "no non-executing control",
        "no 403",
        "not verified",
        "not decided",
        "not measured",
        "not exercised",
        "not re-read",
        "not captured",
        "not recorded",
        "not present",
        "no error",
        "no error text",
        "no dbms error",
        "no timing",
        "no divergence",
        "absence of evidence",
        "absence",
        "not proven",
        "were not proven",
        "not reproduced",
        "failed before",
        "failed to reproduce",
        "never executed",
        "never verified",
        "n/a",
        "需要",
        "尚未",
        "未取得",
        "未完成",
        "未观测",
        "未回读",
        "未验证",
        "未执行",
        "缺少",
        "无法把",
        "不能否定",
        "不能确认",
        "仍属候选",
        "均未",
        "not attempted",
        "unknown",
        "no response",
        "no evidence",
        "nothing appeared",
    )
    return not any(marker in text for marker in missing)


def claim_id_for(
    item: Mapping[str, Any],
    *,
    task_id: str = "",
    resolved_target: str = "",
) -> str:
    """Stable claim identity, independent of any target-specific naming."""

    # ``channel`` is the alias the judge contract itself offers for
    # ``channel_id``, so it has to be part of identity too: without it a row that
    # used the alias fell through to the text hash below, and two different
    # channels with no claim text collapsed into one record (measured 2026-09-17 on
    # rows shaped like r21's ``{"channel": "technology-disclosure", ...}``).
    for key in ("claim_id", "channel_id", "channel", "work_order_id", "finding_id", "hypothesis_id"):
        value = str(item.get(key) or "").strip()
        if value:
            return value
    class_token = ""
    for key in ("category", "vulnerability_class", "class", "cwe"):
        value = str(item.get(key) or "").strip()
        if value:
            class_token = class_alias(value)
            break
    target = str(
        resolved_target
        or item.get("target")
        or item.get("url")
        or item.get("endpoint")
        or ""
    ).strip()
    if class_token and target and is_vulnerability_class(class_token):
        return semantic_claim_id(
            claim_class=class_token,
            target=target,
            method=str(item.get("method") or ""),
            location=str(item.get("location") or ""),
            parameter=str(item.get("parameter") or item.get("param") or ""),
        )
    subject = " ".join(
        str(item.get(key) or "")
        for key in ("claim", "judgement", "summary", "objective")
    ).strip()
    if not subject:
        subject = ",".join(_refs_of(item))
    digest = hashlib.sha256(f"{task_id}|{subject}".encode("utf-8")).hexdigest()[:16]
    return f"claim_{digest}"


def semantic_claim_id(
    *,
    claim_class: str,
    target: str,
    method: str = "",
    location: str = "",
    parameter: str = "",
) -> str:
    class_token = class_alias(claim_class)
    normalized_target = str(target or "").strip()
    if not class_token or not normalized_target:
        return ""
    identity = {
        "class": class_token,
        "target": normalized_target,
        "method": str(method or "").strip().upper(),
        "location": str(location or "").strip().lower(),
        "parameter": str(parameter or "").strip(),
    }
    digest = hashlib.sha256(
        json.dumps(identity, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()[:16]
    return f"claim_{digest}"


def is_judgement(item: Mapping[str, Any]) -> bool:
    """True only when the entry actually states a verdict or a gap.

    Turn payloads also carry descriptive entries ("root 302 Found, Server
    Apache/2.4.25 - liveness observation") that have no status at all.  Those
    are observations, not claims: treating them as "tried and inconclusive"
    would inflate the ledger and make the report header meaningless, so they
    are counted separately as skipped entries instead.
    """

    for key in ("status", "decision", "judgement_status"):
        if str(item.get(key) or "").strip():
            return True
    for key in ("missing", "counterexample", "reproducible_counterexample"):
        value = item.get(key)
        if isinstance(value, str) and value.strip():
            return True
        if isinstance(value, (list, tuple)) and any(str(entry).strip() for entry in value):
            return True
    return False


class JudgementRecord(BaseModel):
    """One claim's terminal record (last write wins, history retained)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = LEDGER_SCHEMA_VERSION
    claim_id: str = Field(min_length=1)
    #: ``judgement`` for a claim verdict, ``applicability`` for a unit's class
    # judgement.  One ledger, two record types.
    record_type: str = "judgement"
    applicability: dict[str, Any] | None = None
    skill_contract: dict[str, Any] | None = None
    subagent_usage: dict[str, Any] | None = None
    # the sources each claim of one turn leaned on (model-declared).
    source_usage: tuple[dict[str, Any], ...] = ()
    #: ``declared`` when the producer named the claim (channel/finding id);
    #: ``hashed`` when the id had to be derived from the claim text, which is
    #: the case that makes a re-worded claim a new record (self-audit A-1).
    claim_id_source: str = "hashed"
    claim_kind: str = CLAIM_KIND_OBSERVATION
    #: Vulnerability class the claim is about (from the judgement's own
    #: category/class/cwe signals).  Empty for observation/coverage claims.
    claim_class: str = ""
    claim: str = ""
    target: str = ""
    evidence_refs: tuple[str, ...] = ()
    evidence_shapes: tuple[str, ...] = ()
    status: str = STATUS_INCONCLUSIVE
    depth: str = DEPTH_EVIDENCE_ONLY
    verified_by: tuple[str, ...] = ()
    missing: tuple[str, ...] = ()
    # The reproducible counterexample behind a ``refuted`` verdict.  The
    #: disposition ledger refuses to read "we tried and it did not appear" as a
    #: refutation, so without a field to carry the counterexample the whole pipeline
    #: could only ever produce ``accepted`` or ``inconclusive`` -- measured
    #: 2026-09-18: ``obligations_from_judgements`` passed no counterexample at all.
    counterexample: dict[str, Any] | None = None
    # the row stated its own mechanism (``other:<name>``) and satisfied the
    #: structural checks for it.  Recorded (with the name) so the reading can say how
    #: often the vocabulary was not enough -- a shape that only a fixed list allowed
    #: would never show up here.
    custom_shape_used: bool = False
    custom_shape: str = ""
    reason: str = ""
    source: str = ""
    task_id: str = ""
    # F40 (AS-11): the Host subgraph node that produced this record.  The node id
    #: was already in the turn metadata and was dropped here, so "which node
    #: decided this" could not be answered from the ledger -- the layer boundary
    #: lost the identity of the layer that spoke.
    node_id: str = ""
    decided_by: str = "platform"
    decided_at: str = ""
    revision: int = 1
    history: tuple[dict[str, Any], ...] = ()

    @property
    def accepted(self) -> bool:
        return self.status == STATUS_ACCEPTED

    @property
    def accepted_finding(self) -> bool:
        """True only for an accepted, *bound* claim about a vulnerability class.

        F70 (r22, 2026-09-17): a channel was recorded ``confirmed`` with
        ``target=""`` and ``evidence_ref=""`` while the required depth was
        ``l4_control``.  "Accepted" is the judge's word; a finding the platform
        cannot point at (no target) or re-open (no evidence) is not something a
        report may publish.  :attr:`accepted_finding_gap` says which half is
        missing.
        """

        return (
            self.accepted
            and self.claim_kind == CLAIM_KIND_FINDING
            and not self.accepted_finding_gap
        )

    @property
    def accepted_finding_gap(self) -> str:
        """Return "" when an accepted finding may be published, else the reason.

        Deliberately separate from :attr:`status`: the judge's own word
        ("accepted") stays recorded verbatim, and this answers the different
        question "is it bound well enough to publish?".
        """

        if not self.accepted or self.claim_kind != CLAIM_KIND_FINDING:
            return ""
        if not any(str(ref).strip() for ref in self.evidence_refs):
            return "accepted_without_evidence_ref"
        if not str(self.target or "").strip():
            return "accepted_without_target_binding"
        return ""


class JudgementLedger(BaseModel):
    """All records plus the evidence-reference index the consumers read."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = LEDGER_SCHEMA_VERSION
    records: dict[str, JudgementRecord] = Field(default_factory=dict)
    status_by_evidence_ref: dict[str, str] = Field(default_factory=dict)
    record_by_evidence_ref: dict[str, str] = Field(default_factory=dict)
    skipped_entry_count: int = 0

    def accepted_claim_ids(self) -> frozenset[str]:
        return frozenset(
            claim_id for claim_id, record in self.records.items() if record.accepted
        )

    def accepted_finding_claim_ids(self) -> frozenset[str]:
        """The set the report's findings section must equal."""

        return frozenset(
            claim_id
            for claim_id, record in self.records.items()
            if record.accepted_finding
        )

    def record_for_evidence(self, evidence_id: str) -> JudgementRecord | None:
        claim_id = self.record_by_evidence_ref.get(str(evidence_id or "").strip())
        return self.records.get(claim_id) if claim_id else None

    def status_for_evidence(self, evidence_id: str) -> str:
        record = self.record_for_evidence(evidence_id)
        return record.status if record is not None else ""

    def record_for_claim(self, claim_id: str) -> JudgementRecord | None:
        return self.records.get(str(claim_id or "").strip())


def _binding_text(binding: Any) -> str:
    """One canonical string for a recorded target binding, or ""."""

    if isinstance(binding, str):
        return binding.strip()
    if not isinstance(binding, Mapping):
        return ""
    url = str(binding.get("url") or "").strip()
    if url:
        return url
    domain = str(binding.get("domain") or "").strip()
    if domain:
        return domain
    ip = str(binding.get("ip") or "").strip()
    service = str(binding.get("service") or "").strip()
    port = binding.get("port")
    if ip and port:
        return f"{service + '://' if service else ''}{ip}:{port}"
    if ip:
        return ip
    asset_id = str(binding.get("asset_id") or "").strip()
    return asset_id


def _evidence_target_index(events: Iterable[Any]) -> dict[str, str]:
    """evidence_id -> the target its recorder bound it to (F36②).

    Read from wherever the event stream records it.  A turn carries its evidence in
    three places and all three matter: the folded ``observation_evidence_refs``, the
    top-level ``evidence_refs`` (older writers), and -- the one that was missed and
    left r17s's finding target-less -- ``tool_result_envelopes[*].evidence_refs``,
    which is where ``build_tool_result_envelope`` actually puts the reference with
    its ``target_binding``.
    """

    index: dict[str, str] = {}
    for event in events or ():
        payload = (
            getattr(event, "payload", None)
            if not isinstance(event, Mapping)
            else event.get("payload")
        )
        if not isinstance(payload, Mapping):
            continue
        bodies = [payload]
        inner = payload.get("payload")
        if isinstance(inner, Mapping):
            bodies.append(inner)
        for body in bodies:
            call_targets = {
                str(call.get("result_envelope_id") or "").strip(): _target_from_arguments(
                    call.get("arguments")
                )
                for call in body.get("tool_calls") or ()
                if isinstance(call, Mapping)
                and str(call.get("result_envelope_id") or "").strip()
            }
            for ref in _iter_evidence_refs(body):
                evidence_id = str(ref.get("evidence_id") or "").strip()
                if not evidence_id or evidence_id in index:
                    continue
                text = _binding_text(ref.get("target_binding"))
                if text:
                    index[evidence_id] = text
            for envelope in body.get("tool_result_envelopes") or ():
                if not isinstance(envelope, Mapping):
                    continue
                envelope_target = _binding_text(envelope.get("target_binding"))
                if not envelope_target:
                    envelope_target = _target_from_arguments(
                        envelope.get("request_arguments")
                    )
                if not envelope_target:
                    envelope_target = call_targets.get(
                        str(envelope.get("envelope_id") or ""),
                        "",
                    )
                if not envelope_target:
                    continue
                for key in (*_EVIDENCE_REF_CONTAINERS, "evidence_ref_ids", "observation_evidence_ref_ids"):
                    for ref in envelope.get(key) or ():
                        if isinstance(ref, Mapping):
                            evidence_id = str(
                                ref.get("evidence_id")
                                or ref.get("id")
                                or ref.get("evidence_ref")
                                or ""
                            ).strip()
                        else:
                            evidence_id = str(ref or "").strip()
                        if evidence_id:
                            index.setdefault(evidence_id, envelope_target)
    return index


def _target_from_arguments(arguments: Any) -> str:
    if not isinstance(arguments, Mapping):
        return ""
    for key in ("url", "target", "endpoint", "host", "ip"):
        value = str(arguments.get(key) or "").strip()
        if value:
            return value
    return ""


def _evidence_shape_index(events: Iterable[Any]) -> dict[str, str]:
    """evidence_id -> the shape the model's judgement row declared."""

    index: dict[str, str] = {}
    for event in events or ():
        payload = (
            getattr(event, "payload", None)
            if not isinstance(event, Mapping)
            else event.get("payload")
        )
        if not isinstance(payload, Mapping):
            continue
        bodies = [payload]
        inner = payload.get("payload")
        if isinstance(inner, Mapping):
            bodies.append(inner)
        for body in bodies:
            holders = [body]
            metadata = body.get("metadata")
            if isinstance(metadata, Mapping):
                holders.append(metadata)
            for holder in holders:
                rows = (
                    holder.get("evidence_judgements")
                    or holder.get("judgements")
                    or holder.get("channel_verdicts")
                    or ()
                )
                for row in rows or ():
                    if not isinstance(row, Mapping):
                        continue
                    shape = str(row.get("shape") or row.get("evidence_shape") or "").strip()
                    if not shape:
                        continue
                    refs = _strings(
                        row.get("evidence_refs")
                        or row.get("evidence_ref")
                        or row.get("evidence_id")
                    )
                    for ref in refs:
                        index.setdefault(ref, shape)
    return index


#: Containers a recorded turn keeps evidence references in.  Listed explicitly
#: rather than searched blindly: a deep walk would also pick up ids quoted inside
#: free text, which is the kind of "found it somewhere" this codebase avoids.
_EVIDENCE_REF_CONTAINERS: tuple[str, ...] = (
    "evidence_refs",
    "evidence_references",
    "observation_evidence_refs",
)


def _iter_evidence_refs(body: Mapping[str, Any]) -> Iterable[Mapping[str, Any]]:
    """Every evidence reference one recorded body carries."""

    for key in _EVIDENCE_REF_CONTAINERS:
        for ref in body.get(key) or ():
            if isinstance(ref, Mapping):
                yield ref
    for envelope in body.get("tool_result_envelopes") or ():
        if not isinstance(envelope, Mapping):
            continue
        for key in _EVIDENCE_REF_CONTAINERS:
            for ref in envelope.get(key) or ():
                if isinstance(ref, Mapping):
                    yield ref


def _target_from_evidence_refs(refs: Sequence[str], targets: Mapping[str, str] | None) -> str:
    """The first cited evidence whose recorder bound it to a target.

    A cited id that is a *unique prefix* of exactly one recorded id resolves too:
    measured 2026-09-17, r21's judge wrote ``ev_tool_9f05c61a784746f24a77`` for the
    recorded ``ev_tool_9f05c61a784746f24a770725`` -- the real evidence carried a
    target binding, and only the abbreviation hid it.  An ambiguous prefix resolves
    to nothing: guessing which record was meant is exactly what this codebase does
    not do.
    """

    if not targets:
        return ""
    for ref in refs or ():
        token = str(ref).strip()
        text = targets.get(token)
        if text:
            return text
        if len(token) >= 12:
            candidates = [key for key in targets if key.startswith(token)]
            if len(candidates) == 1:
                return targets[candidates[0]]
    return ""


def _record_from_item(
    item: Mapping[str, Any],
    *,
    task_id: str = "",
    decided_at: str = "",
    source: str = "",
    revision: int = 1,
    history: Sequence[Mapping[str, Any]] = (),
    declared_class: str = "",
    declared_target: str = "",
    evidence_targets: Mapping[str, str] | None = None,
    node_id: str = "",
) -> JudgementRecord:
    refs = _refs_of(item)
    shapes = infer_evidence_shapes(item)
    shape = shapes[0] if shapes else "response_bound"
    claim_class = ""
    for key in ("category", "vulnerability_class", "class", "cwe"):
        value = str(item.get(key) or "").strip().lower().replace("-", "_").replace(" ", "_")
        if value:
            claim_class = value
            break
    # The channel's own declaration is the fallback, never a replacement: a
    # judgement that restates the class wins, and one that only names the
    # channel still inherits it (see ``infer_claim_kind``).
    if not claim_class:
        claim_class = str(declared_class or "").strip()
    if not claim_class:
        claim_class = _class_from_claim_text(
            " ".join(
                str(item.get(key) or "")
                for key in ("claim", "judgement", "summary")
            )
        )
    claim_kind = infer_claim_kind(item, shape=shape, declared_class=claim_class)
    status = _coerce_status(item.get("status") or item.get("decision") or item.get("judgement_status"))
    missing = list(_strings(item.get("missing")))
    if not claim_class and MISSING_CLASS_UNSTATED not in missing:
        # "no class" used to be a blank field -- the platform had substituted
        # its own default (unclassified) and nothing said so.  The gap is now an
        # explicit, countable state (it does not change any verdict: an unclassified
        # row already falls back to the generic evidence-only floor).
        missing.append(MISSING_CLASS_UNSTATED)
    reason = str(item.get("reason") or item.get("summary") or item.get("judgement") or "").strip()
    # Whether the class standard applied here (findings only).  Declared before the branch
    # so the record can read its custom-shape flag without guessing.
    standard_verdict: Any = None
    custom_mechanism = ""

    if status == STATUS_ACCEPTED:
        if not refs:
            status = STATUS_NEEDS_EVIDENCE
            missing.append(MISSING_TARGET_BOUND_REF)
            reason = (reason + " " if reason else "") + (
                "accepted judgements must cite a target-bound evidence reference"
            )
        elif shape == "version_association":
            status = STATUS_NEEDS_EVIDENCE
            missing.append(MISSING_BASELINE_PAIR)
            reason = (reason + " " if reason else "") + (
                "a version/fingerprint association can only produce a candidate"
            )
        elif claim_kind == CLAIM_KIND_FINDING:
            # the class's own burden of proof.  The platform
            # holds the threshold; the model holds the verdict.  A claim whose
            # cited shapes do not carry that class is downgraded to
            # ``needs_evidence`` **with a named gap** -- not refuted, not
            # silently accepted, and still published as a candidate.
            #
            # Only findings carry a class threshold: an accepted *observation*
            # ("this interface exists") or a coverage claim is not a statement
            # about a vulnerability class, so no class standard applies to it.
            declared_tokens = _declared_shape_tokens(item)
            declared_shape = bool(declared_tokens) or shape != DEFAULT_EVIDENCE_SHAPE
            legacy_descriptive_shape = any(
                candidate not in EVIDENCE_SHAPES
                and not candidate.startswith("other:")
                for candidate in declared_tokens
            )
            # A declared shape the vocabulary does not know is a gap, not a licence to
            # fall back to the platform default: silently substituting ``response_bound``
            # for "i_think_so" is how an unknown class could be accepted on evidence
            # nobody can check.
            custom_mechanism = next(
                (
                    custom_shape_name(candidate)
                    for candidate in declared_tokens
                    if custom_shape_name(candidate)
                ),
                "",
            )
            unrecognized_declared = (
                bool(declared_tokens)
                and not shapes
            )
            # What the row *declared* is what gets judged.  ``infer_evidence_shape`` only
            # returns shapes the judge list already knows, so a declared-but-unknown token
            # (including the model's own ``other:<name>``) would be replaced by the
            # platform default before anyone looked at it -- which is how a legal shape was
            # silently downgraded and how an unknown one could pass.
            declared_shapes = shapes
            standard_verdict = evaluate_evidence_standard(
                claim_class=claim_class,
                shapes=declared_shapes,
                declared_shape=True if declared_shapes is not shapes else declared_shape,
                # The vocabulary is ours to state and the model's to choose from: an
                # unknown class may bring a new class name, not a new kind of evidence.
                recognized_shapes=tuple(EVIDENCE_SHAPES),
                # ``other:<name>`` is allowed when the row is structurally complete: it
                # cites a target-bound reference and says why that mechanism proves this
                # class.  The name itself is checked by ``shape_vocabulary``.
                custom_shape_ok=bool(custom_mechanism)
                and bool(refs)
                and bool(str(item.get("reason") or item.get("summary") or "").strip()),
                has_sensitivity_basis=_has_structured_basis(
                    item,
                    ("sensitivity_basis", "sensitivity", "sensitivity_reason", "basis"),
                )
                or (
                    legacy_descriptive_shape
                    and len(reason.strip()) >= 80
                ),
            )
            if not standard_verdict.satisfied:
                status = STATUS_NEEDS_EVIDENCE
                if standard_verdict.table_unavailable:
                    missing.append(MISSING_STANDARDS_UNAVAILABLE)
                if standard_verdict.needs_declared_shape:
                    missing.append(MISSING_EVIDENCE_SHAPE_UNSTATED)
                if standard_verdict.needs_shape_vocabulary:
                    missing.append(MISSING_EVIDENCE_SHAPE_UNRECOGNIZED)
                if unrecognized_declared and MISSING_EVIDENCE_SHAPE_UNRECOGNIZED not in missing:
                    # Say exactly what is wrong: the row named a shape nobody can check,
                    # which is a different repair from "the class floor needs a
                    # different shape".
                    missing.append(MISSING_EVIDENCE_SHAPE_UNRECOGNIZED)
                if standard_verdict.needs_sensitivity_rationale:
                    missing.append(MISSING_SENSITIVITY_RATIONALE)
                required_shapes = set(
                    standard_verdict.standard.required_shapes
                    if standard_verdict.standard is not None
                    else ()
                )
                if required_shapes and not required_shapes.intersection(shapes):
                    missing.append(MISSING_INSUFFICIENT_SHAPE)
                needed = ", ".join(standard_verdict.accepted_shapes) or "a declared evidence shape"
                reason = (reason + " " if reason else "") + (
                    f"the evidence recorded for this class does not meet its standard "
                    f"({standard_verdict.source}); shapes that would: {needed}"
                )
    elif _has_counterexample(item):
        # A reproducible counterexample *is* a refutation, whatever word the
        # producer used for it.
        status = STATUS_REFUTED
    elif status in {STATUS_REFUTED, STATUS_INCONCLUSIVE}:
        # Three-state discipline: "tried and did not reproduce" stays
        # inconclusive and must say what would be needed to refute it, so
        # nobody reads it as "we proved it is not there".
        status = STATUS_INCONCLUSIVE
        missing.append(MISSING_COUNTEREXAMPLE)

    depth = depth_for_shapes(shapes) if status == STATUS_ACCEPTED else depth_for_shapes(shapes)
    # the verdict is on the record but nobody wrote why.  Marked here -- after
    # every platform substitution above -- so a row the platform *did* explain is
    # not accused of being silent.  It changes no verdict; it makes the gap
    # countable (mirrors ``class_unstated``).
    if not reason and MISSING_REASON_UNSTATED not in missing:
        missing.append(MISSING_REASON_UNSTATED)
    # F36②: derive a missing target from recorded evidence/registration facts,
    # never by guessing from a target name.
    canonical_target = str(
        item.get("target")
        or item.get("target_binding")
        or item.get("url")
        or item.get("endpoint")
        or _target_from_evidence_refs(refs, evidence_targets)
        or str(declared_target or "").strip()
        or ""
    )[:400]
    declared_claim_id = any(
        str(item.get(key) or "").strip()
        for key in ("claim_id", "channel_id", "finding_id", "hypothesis_id")
    )
    canonical_claim_id = claim_id_for(
        item,
        task_id=task_id,
        resolved_target=canonical_target,
    )
    return JudgementRecord(
        claim_id=canonical_claim_id,
        claim_id_source=(
            "declared"
            if declared_claim_id
            else "semantic"
            if canonical_claim_id.startswith("claim_")
            and claim_class
            and canonical_target
            else "hashed"
        ),
        claim_kind=claim_kind,
        claim_class=claim_class,
        claim=str(item.get("claim") or item.get("judgement") or item.get("summary") or "")[:600],
        target=canonical_target,
        evidence_refs=refs,
        evidence_shapes=shapes,
        status=status,
        depth=depth if status in {STATUS_ACCEPTED, STATUS_NEEDS_EVIDENCE} else DEPTH_EVIDENCE_ONLY,
        verified_by=verifiers_for_shapes(shapes) if status == STATUS_ACCEPTED else (),
        missing=tuple(dict.fromkeys(missing)),
        counterexample=_counterexample_of(item),
        # how often the model had to name its own mechanism, and which one.  A
        # reading of 0 on every class would mean the vocabulary is doing the deciding.
        custom_shape_used=bool(standard_verdict and standard_verdict.custom_shape_used),
        custom_shape=str(custom_mechanism or "")[:80],
        reason=reason[:1200],
        source=source,
        task_id=task_id,
        node_id=str(node_id or "")[:120],
        decided_by=str(
            item.get("decided_by")
            or ("platform" if status == STATUS_ACCEPTED else "platform+model")
        ),
        decided_at=decided_at,
        revision=revision,
        history=tuple(dict(entry) for entry in history),
    )


def canonicalize_judgement_item(
    item: Mapping[str, Any],
    *,
    declared_class: str = "",
    declared_target: str = "",
    evidence_targets: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Apply the ledger's class standard to one live Judge verdict.

    The Host proving loop and the completion projection used to evaluate the
    same accepted verdict independently.  r42 showed the two views disagreeing:
    the proving loop published a stored-XSS claim as accepted while the ledger
    downgraded the same row for an evidence-shape mismatch.  This function is the
    shared live-entry boundary; callers merge its canonical fields back into the
    verdict before it can affect obligation or hypothesis state.
    """

    record = _record_from_item(
        item,
        declared_class=declared_class,
        declared_target=declared_target,
        evidence_targets=evidence_targets,
    )
    canonical = dict(item)
    canonical.update(
        {
            "claim_id": record.claim_id,
            "claim_kind": record.claim_kind,
            "class": record.claim_class,
            "category": record.claim_class,
            "target": record.target,
            "evidence_refs": list(record.evidence_refs),
            "evidence_shape": (
                record.evidence_shapes[0]
                if record.evidence_shapes
                else DEFAULT_EVIDENCE_SHAPE
            ),
            "evidence_shapes": list(record.evidence_shapes),
            "status": record.status,
            "depth": record.depth,
            "missing": list(record.missing),
            "reason": record.reason,
            "verified_by": list(record.verified_by),
            "decided_by": record.decided_by,
        }
    )
    return canonical


def accepted_evidence_shapes_for_class(claim_class: Any) -> tuple[str, ...]:
    """Return the class floor for the independent Judge, never for the prover.

    The Host Judge already owns the verdict.  Withholding the class's accepted
    shape names made it choose from the global vocabulary without knowing that,
    for example, path traversal requires a file-content readback rather than a
    generic differential.  This read-only projection is injected only into the
    Judge envelope; the proving Agent still receives the generic evidence
    skeleton and must derive its own mechanism.
    """

    normalized = normalize_class_name(claim_class)
    if not normalized:
        return ()
    try:
        standard = standard_for(normalized)
    except EvidenceStandardsError:
        return ()
    return tuple(standard.required_shapes) if standard is not None else ()


def _class_from_claim_text(text: str) -> str:
    """Infer one class only when the claim unambiguously names one class."""

    lowered = " ".join(str(text or "").lower().replace("_", " ").replace("-", " ").split())
    if not lowered:
        return ""
    candidates: set[str] = set()
    phrases = {
        **{
            phrase: class_alias(token)
            for phrase, token in {
                "sql注入": "sqli",
                "sql 注入": "sqli",
                "盲注": "sqli",
                "跨站脚本": "xss",
                "跨站请求伪造": "csrf",
                "命令注入": "command_injection",
                "远程代码执行": "command_injection",
                "代码执行": "command_injection",
                "路径遍历": "path_traversal",
                "目录遍历": "path_traversal",
                "文件包含": "path_traversal",
                "文件上传": "file_upload",
                "默认口令": "default_credentials",
                "默认凭据": "default_credentials",
                "弱口令": "default_credentials",
                "认证绕过": "auth_bypass",
                "鉴权绕过": "auth_bypass",
                "访问控制": "access_control",
                "越权": "access_control",
                "信息泄露": "info_disclosure",
                "信息披露": "info_disclosure",
                "安全配置错误": "security_misconfiguration",
                "目录列表": "autoindex",
                "开放重定向": "open_redirect",
            }.items()
        },
        **{
            alias.replace("_", " "): canonical
            for alias, canonical in CLASS_ALIASES.items()
        },
        **{
            token.replace("_", " "): class_alias(token)
            for token in VULNERABILITY_CLASS_VOCABULARY
            if not is_surface_category(token)
        },
    }
    for phrase, canonical in phrases.items():
        if len(phrase) < 3:
            continue
        if re.search(rf"(?<![a-z0-9]){re.escape(phrase)}(?![a-z0-9])", lowered):
            candidates.add(canonical)
    return next(iter(candidates)) if len(candidates) == 1 else ""


def _iter_judgement_lists(payload: Mapping[str, Any]) -> Iterable[tuple[str, list[Any]]]:
    """Yield (source label, judgement list) pairs from one event payload."""

    direct = payload.get("evidence_judgements")
    if isinstance(direct, list) and direct:
        yield ("event", direct)
    metadata = payload.get("metadata")
    if isinstance(metadata, Mapping):
        nested = metadata.get("evidence_judgements")
        if isinstance(nested, list) and nested:
            yield ("metadata", nested)


def judge_node_judgements(body: Mapping[str, Any]) -> tuple[dict[str, Any], ...]:
    """A Judge-node turn's verdicts, expressed as judgements.

    Review 01/02 make the Evidence Judge the only acceptance authority, and the
    judge node is where the model is asked to judge.  Measured r19 (2026-09-16):
    the model wrote ``channel_verdicts`` (106 rows, with ``channel``/``class``/
    ``evidence``) and **never** ``evidence_judgements``, so the ledger recorded
    zero judgements, ``judged`` stayed 0 and nothing could ever be accepted --
    a perfect worker output that the platform simply did not read.

    The mapping is deliberately conservative: a ``confirmed`` verdict becomes
    ``accepted`` only when it cites evidence (otherwise ``needs_evidence``), and
    ``refuted`` only with a reproducible counterexample (otherwise
    ``inconclusive``) -- exactly the rules ``_record_from_item`` then enforces.
    Verdicts written by any *other* node stay declarations: only the judge may
    accept.
    """

    metadata = body.get("metadata") if isinstance(body.get("metadata"), Mapping) else {}
    node = str(
        metadata.get("target_phase")
        or body.get("target_phase")
        or ""
    ).strip().lower()
    if node not in {"verify", "host_evidence_judge"}:
        return ()
    rows: list[dict[str, Any]] = []
    for source in (body.get("channel_verdicts"), metadata.get("channel_verdicts")):
        for item in source or ():
            if not isinstance(item, Mapping):
                continue
            raw_label = str(
                item.get("channel")
                or item.get("channel_id")
                or item.get("channel_finding_id")
                or item.get("finding_id")
                or ""
            ).strip()
            claim_id, label_category = split_channel_label(raw_label)
            if not claim_id:
                continue
            verdict = str(item.get("verdict") or item.get("status") or "").strip().lower()
            refs = verdict_evidence_refs(item)
            category = verdict_category(item) or label_category
            if verdict in {"confirmed", "accepted", "validated"} and refs:
                if not category:
                    # A confirmation whose class nobody stated cannot be a
                    # *finding*: r21 accepted such a channel and the ledger had
                    # to record it as an observation, so the run had accepted
                    # claims and zero confirmed findings.  Keep the verdict, name
                    # the gap, and let the judge's contract retry supply it.
                    status = STATUS_NEEDS_EVIDENCE
                    missing = ("class",)
                else:
                    status = STATUS_ACCEPTED
                    missing = ()
            elif verdict in {"confirmed", "accepted", "validated"}:
                status = STATUS_NEEDS_EVIDENCE
                missing = (MISSING_TARGET_BOUND_REF,)
            elif verdict in {"refuted", "rejected", "false_positive"}:
                status = STATUS_REFUTED if _has_counterexample(item) else STATUS_INCONCLUSIVE
                missing = () if status == STATUS_REFUTED else (MISSING_COUNTEREXAMPLE,)
            else:
                status = STATUS_INCONCLUSIVE
                missing = (MISSING_COUNTEREXAMPLE,)
            rows.append(
                {
                    "claim_id": claim_id,
                    "channel_id": claim_id,
                    "status": status,
                    "category": category,
                    "evidence_refs": list(refs),
                    "evidence_shape": str(item.get("evidence_shape") or ""),
                    # the judge's own sensitivity basis must survive this
                    # mapping -- otherwise the class standard demands something
                    # the platform throws away while the ledger reads it.
                    "sensitivity_basis": _basis_passthrough(item),
                    "missing": list(missing),
                    "reason": str(item.get("note") or item.get("detail") or item.get("reason") or "")[:600],
                    "decided_by": "host_evidence_judge",
                    "information_source": "",
                }
            )
    return tuple(rows)


def _registration_record(
    registration: Mapping[str, Any],
    *,
    event_type: str,
    task_id: str,
    decided_at: str,
    revision: int,
    history: Sequence[Mapping[str, Any]] = (),
    evidence_targets: Mapping[str, str] | None = None,
    node_id: str = "",
) -> JudgementRecord:
    """The record an *opening* writes: not a verdict, an obligation.

    ``not_attempted`` is the honest state of a channel nobody has judged yet.
    It is a terminal ledger status (so "never adjudicated" is expressible and
    countable instead of silently missing) but it is explicitly not an accepted
    finding, so it can never close coverage, satisfy the high-risk gate, or be
    counted as a vulnerability.
    """

    category = str(registration.get("category") or "").strip()
    status = str(registration.get("status") or STATUS_NOT_ATTEMPTED).strip()
    if status not in TERMINAL_STATUSES:
        status = STATUS_NOT_ATTEMPTED
    missing = _strings(registration.get("missing")) or (
        (MISSING_PLATFORM_JUDGEMENT,) if status == STATUS_NOT_ATTEMPTED else ()
    )
    evidence_refs = _strings(registration.get("evidence_refs"))
    claim_kind = (
        CLAIM_KIND_FINDING if is_vulnerability_class(category) else CLAIM_KIND_COVERAGE
    )
    return JudgementRecord(
        claim_id=str(registration.get("claim_id") or ""),
        claim_kind=claim_kind,
        claim_class=category,
        claim=str(registration.get("claim") or ""),
        # F36②: an opening carries the same identity obligation as a verdict.  The
        # declaration's own target/url/endpoint comes first, then the target the
        # cited evidence was recorded with -- r21's channel_registration row cited
        # evidence that carried a full binding while the record named no target.
        target=str(
            registration.get("target")
            or registration.get("url")
            or registration.get("endpoint")
            or _target_from_evidence_refs(evidence_refs, evidence_targets)
            or ""
        )[:400],
        evidence_refs=evidence_refs,
        status=status,
        depth=DEPTH_EVIDENCE_ONLY,
        missing=missing,
        node_id=str(node_id or "")[:120],
        reason=str(registration.get("reason") or "")
        or (
            "the orchestrator opened this channel; no evidence verdict has been "
            "recorded for it yet"
        ),
        source=registration_source(event_type),
        task_id=task_id,
        decided_by="platform",
        decided_at=decided_at,
        claim_id_source="declared",
        revision=revision,
        history=tuple(dict(entry) for entry in history),
    )


#: How far a projection-written record has got.  A later event may move a claim
#: up this ladder (never down): an opening can be replaced by "declared, not
#: judged", which can be replaced by "attempted and refuted".  `accepted` is not
#: on the ladder because only a judgement may write it.
_DECLARED_STATUS_RANK: dict[str, int] = {
    STATUS_NOT_ATTEMPTED: 0,
    STATUS_NEEDS_EVIDENCE: 1,
    STATUS_INCONCLUSIVE: 2,
    STATUS_REFUTED: 3,
}


def _declares_more_facts(previous: JudgementRecord, registration: Mapping[str, Any]) -> bool:
    """True when this opening knows something the recorded one did not.

    Claims are opened in one event and described in another (the ref list and
    the object that carries the class), and the two orders both occur, so a
    second opening at the same status must not replace a declared class with
    `unclassified` or drop a target.
    """

    category = str(registration.get("category") or "")
    if previous.claim_class in {"", UNCLASSIFIED} and category not in {"", UNCLASSIFIED}:
        return True
    return not previous.target and bool(str(registration.get("target") or ""))


def _ingest_channel_registrations(
    ledger: JudgementLedger,
    body: Mapping[str, Any],
    *,
    event_type: str,
    task_id: str,
    decided_at: str,
    evidence_targets: Mapping[str, str] | None = None,
    node_id: str = "",
    claim_aliases: Mapping[str, str] | None = None,
) -> None:
    """Record every claim this payload opened or declared, short of a verdict.

    The rule that makes the ledger the single id space: an opening may create a
    record and a declaration may *refine* an earlier projection-written record,
    but nothing here can replace a record a judge wrote, and nothing can walk a
    claim back down the ladder.  That way re-running the projection over the
    same events converges, and a late event cannot resurrect a decided claim.
    """

    declared = [
        {**row, "status": row.get("status") or STATUS_NOT_ATTEMPTED}
        for row in channel_registrations(body)
    ] + [dict(row) for row in declared_verdicts(body)]
    for registration in declared:
        claim_id = str(registration.get("claim_id") or "").strip()
        if not claim_id:
            continue
        # The opening and the verdict have to land on the same record even when the
        # payload opened the claim under one id and judged it under the other.
        claim_id = (claim_aliases or {}).get(claim_id, claim_id)
        status = str(registration.get("status") or STATUS_NOT_ATTEMPTED).strip()
        previous = ledger.records.get(claim_id)
        if previous is not None and not is_registration_source(previous.source):
            continue
        if previous is not None:
            new_rank = _DECLARED_STATUS_RANK.get(status, 0)
            old_rank = _DECLARED_STATUS_RANK.get(previous.status, 0)
            if new_rank < old_rank:
                continue
            same_facts = (
                previous.claim_class == str(registration.get("category") or "")
                and previous.target == str(registration.get("target") or "")
            )
            if new_rank == old_rank:
                if same_facts or not _declares_more_facts(previous, registration):
                    continue
        history = (
            (
                {
                    "status": previous.status,
                    "reason": previous.reason,
                    "at": previous.decided_at,
                },
            )
            if previous is not None
            else ()
        )
        ledger.records[claim_id] = _registration_record(
            registration,
            event_type=event_type,
            task_id=task_id,
            decided_at=decided_at,
            revision=(previous.revision + 1) if previous is not None else 1,
            evidence_targets=evidence_targets,
            node_id=node_id,
            history=history,
        )


def _event_body(event: Any) -> Mapping[str, Any]:
    """The payload body a turn writer wrote facts into (nested preferred)."""

    payload = (
        getattr(event, "payload", None)
        if not isinstance(event, Mapping)
        else event.get("payload")
    )
    if not isinstance(payload, Mapping):
        return {}
    nested = payload.get("payload")
    return nested if isinstance(nested, Mapping) else payload


def _declared_classes_across_events(events: Sequence[Any]) -> dict[str, dict[str, str]]:
    """Merged declared facts per claim id, over the whole run.

    Later declarations win, so a producer that re-emits an object with a filled
    in category upgrades the earlier, thinner one -- and every judgement read
    afterwards sees the same merged view the channel projection does.
    """

    merged: dict[str, dict[str, str]] = {}
    for event in events:
        body = _event_body(event)
        if not body:
            continue
        for claim_id, facts in declared_claim_facts(body).items():
            if not facts:
                continue
            row = merged.setdefault(claim_id, {})
            for key, value in facts.items():
                if value:
                    row[key] = value
    return merged


def _claim_id_aliases_across_events(events: Sequence[Any]) -> dict[str, str]:
    """One channel, one name: the ids a declared claim object gives the same claim.

    A host node names its channels twice -- the ref the platform opened them under
    (``web_existence:setup-php-200``) and the candidate/finding id the node's verdict
    cites (``candidate:asm-technology-94247a25f524``) -- and the payload declares both on
    one object: ``{"id": "web_existence:setup-php-200", "channel_finding_id":
    "candidate:asm-technology-94247a25f524"}``.  Keyed by the opening's id, the verdict
    lands on a second record, and the ledger then reads "nine channels opened and never
    judged" about nine channels the same node had just judged (measured on the first full
    acceptance run).  The mapping the payload already carries is the fix; no id is
    invented here.
    """

    aliases: dict[str, str] = {}
    for event in events or ():
        body = _event_body(event)
        if not body:
            continue
        metadata = body.get("metadata") if isinstance(body.get("metadata"), Mapping) else {}
        for holder in (body, metadata):
            for item in holder.get("declared_claim_objects") or ():
                if not isinstance(item, Mapping):
                    continue
                ids = [
                    str(item.get(key) or "").strip()
                    for key in (
                        "id",
                        "claim_id",
                        "channel_id",
                        "channel_finding_id",
                        "finding_id",
                        "ref",
                    )
                ]
                ids = [value for value in ids if value]
                if len(ids) < 2:
                    continue
                # The id the verdict cites wins: that is the name the operator's channel
                # board shows, and the declaration already said the two are one claim.
                canonical = str(item.get("channel_finding_id") or item.get("id") or ids[0]).strip()
                if not canonical:
                    continue
                for value in ids:
                    if value != canonical:
                        aliases.setdefault(value, canonical)
    return aliases


def _subagent_judgements_from_completion(
    body: Mapping[str, Any],
    *,
    evidence_shapes: Mapping[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Transport a sub-agent's structured completion findings to the ledger.

    The child model already wrote the verdict, class, target and evidence refs.
    This only parses the structured ``evidence:{json}`` rows it handed to the
    parent; it never infers or changes a verdict.
    """

    agent_id = str(body.get("agent_id") or "").strip()
    if not agent_id:
        return []
    rows: list[dict[str, Any]] = []
    for finding in body.get("findings") or ():
        text = str(finding or "").strip()
        if not text.startswith("evidence:"):
            continue
        try:
            raw = json.loads(text[len("evidence:") :])
        except json.JSONDecodeError:
            continue
        if not isinstance(raw, Mapping):
            continue
        verdict = str(raw.get("verdict") or raw.get("status") or "").strip().lower()
        if verdict not in {"confirmed", "accepted", "validated"}:
            continue
        evidence_refs = list(
            raw.get("evidence_ref_ids")
            or raw.get("evidence_refs")
            or raw.get("evidence_ref")
            or ()
        )
        if not evidence_refs:
            continue
        category = str(raw.get("channel") or raw.get("category") or raw.get("class") or "").strip()
        if not category:
            continue
        claim_id = f"subagent:{agent_id}:{category}"
        evidence_shape = str(raw.get("evidence_shape") or "").strip()
        if not evidence_shape and evidence_shapes:
            evidence_shape = next(
                (
                    evidence_shapes[str(ref)]
                    for ref in evidence_refs
                    if str(ref) in evidence_shapes
                ),
                "",
            )
        rows.append(
            {
                "claim_id": claim_id,
                "channel_id": claim_id,
                "status": "accepted",
                "category": category,
                "target": str(raw.get("url") or raw.get("target") or ""),
                "method": str(raw.get("method") or ""),
                "parameter": str(raw.get("param") or raw.get("parameter") or ""),
                "evidence_refs": evidence_refs,
                "evidence_shape": evidence_shape,
                "reason": str(raw.get("reason") or raw.get("summary") or ""),
                "decided_by": "subagent",
                "information_source": "subagent",
                "claim_kind": (
                    CLAIM_KIND_FINDING
                    if is_vulnerability_class(category)
                    else CLAIM_KIND_OBSERVATION
                ),
            }
        )
    return rows


def ledger_from_events(events: Sequence[Any]) -> JudgementLedger:
    """Build the ledger from recorded run events (read-only, deterministic)."""

    ledger = JudgementLedger()
    # Declarations are merged over the *whole* stream before any judgement is
    # read, for the same reason the workspace projection does it: a claim is
    # opened by one turn and described by another, in either order.  Reading the
    # class only from the turn that happened to write the verdict is how an
    # accepted finding could be filed as an observation.
    declared_classes = _declared_classes_across_events(events)
    claim_aliases = _claim_id_aliases_across_events(events)
    # F36②: the target each evidence record was bound to.  Read once, over the whole
    # stream, so a verdict written before its evidence sync still gets the binding.
    evidence_targets = _evidence_target_index(events)
    evidence_shapes = _evidence_shape_index(events)
    for event in events:
        event_type = str(
            getattr(event, "event_type", None)
            or (event.get("event_type") if isinstance(event, Mapping) else "")
            or ""
        )
        payload = (
            getattr(event, "payload", None)
            if not isinstance(event, Mapping)
            else event.get("payload")
        )
        if not isinstance(payload, Mapping):
            continue
        body: Mapping[str, Any] = payload
        nested_body = payload.get("payload")
        if isinstance(nested_body, Mapping):
            body = nested_body
        if event_type not in {
            "agent_runtime.tool_loop_turn_recorded",
            # Historical runs used this event before the stage-node executor was
            # retired. It is readable evidence only; no scheduler consumes it.
            "agent_runtime.host_stage_tool_loop_progress",
            "agent_runtime.worker_reported",
            "agent_graph.completed",
            "host.agent_turn.completed",
            "host.evidence.judged",
            JUDGEMENT_LEDGER_EVENT_TYPE,
        }:
            continue
        task_id = str(body.get("task_id") or payload.get("task_id") or "")
        # F40 (AS-11): the node identity crosses the layer boundary with the turn.
        # It was already in the metadata; the ledger simply did not carry it.
        metadata = body.get("metadata") if isinstance(body.get("metadata"), Mapping) else {}
        node_id = str(
            metadata.get("target_phase")
            or body.get("target_phase")
            or payload.get("target_phase")
            or ""
        ).strip().lower()
        decided_at = str(
            getattr(event, "created_at", "")
            or (event.get("created_at") if isinstance(event, Mapping) else "")
            or ""
        )
        # Openings first, verdicts second: a judgement recorded in the same turn
        # as the channel it judges must win, and an opening must never overwrite
        # a verdict written by an earlier turn.
        _ingest_channel_registrations(
            ledger,
            body,
            event_type=event_type,
            task_id=task_id,
            decided_at=decided_at,
            evidence_targets=evidence_targets,
            node_id=node_id,
            claim_aliases=claim_aliases,
        )
        # Judge-node verdicts ride in the same list: they are this run's
        # judgements (see ``judge_node_judgements``), so they get the same
        # acceptance rules and the same ledger record as any other judgement.
        judgement_lists = list(_iter_judgement_lists(body))
        if event_type == "agent_graph.completed":
            subagent_rows = _subagent_judgements_from_completion(
                body,
                evidence_shapes=evidence_shapes,
            )
            if subagent_rows:
                judgement_lists.append(("subagent_completion", subagent_rows))
        if _judge_turn_items := judge_node_judgements(body):
            judgement_lists.append(("judge_node_verdicts", list(_judge_turn_items)))
        for source, items in judgement_lists:
            for raw in items:
                if not isinstance(raw, Mapping):
                    continue
                if not is_judgement(raw):
                    ledger.skipped_entry_count += 1
                    continue
                preliminary_id = claim_id_for(raw, task_id=task_id)
                preliminary_id = claim_aliases.get(preliminary_id, preliminary_id)
                declaration = declared_classes.get(preliminary_id) or {}
                resolved_target = str(
                    raw.get("target")
                    or raw.get("url")
                    or raw.get("endpoint")
                    or _target_from_evidence_refs(_refs_of(raw), evidence_targets)
                    or declaration.get("target")
                    or ""
                )
                resolved_class = ""
                for key in ("category", "vulnerability_class", "class", "cwe"):
                    value = str(raw.get(key) or "").strip()
                    if value:
                        resolved_class = class_alias(value)
                        break
                if not resolved_class:
                    resolved_class = str(declaration.get("category") or "")
                if not resolved_class:
                    resolved_class = _class_from_claim_text(
                        " ".join(
                            str(raw.get(key) or "")
                            for key in ("claim", "judgement", "summary")
                        )
                    )
                has_declared_identity = any(
                    str(raw.get(key) or "").strip()
                    for key in ("claim_id", "channel_id", "channel", "work_order_id", "finding_id", "hypothesis_id")
                )
                claim_id = (
                    preliminary_id
                    if has_declared_identity
                    else semantic_claim_id(
                        claim_class=resolved_class,
                        target=resolved_target,
                        method=str(raw.get("method") or ""),
                        location=str(raw.get("location") or ""),
                        parameter=str(raw.get("parameter") or raw.get("param") or ""),
                    )
                    or preliminary_id
                )
                claim_id = claim_aliases.get(claim_id, claim_id)
                previous = ledger.records.get(claim_id)
                record = _record_from_item(
                    raw,
                    task_id=task_id,
                    decided_at=decided_at,
                    source=f"{event_type}:{source}",
                    revision=(previous.revision + 1) if previous is not None else 1,
                    evidence_targets=evidence_targets,
                    node_id=node_id,
                    history=(
                        (
                            {
                                "status": previous.status,
                                "reason": previous.reason,
                                "at": previous.decided_at,
                            },
                        )
                        if previous is not None
                        else ()
                    ),
                    declared_class=str(declaration.get("category") or ""),
                    # the target travels with the claim id exactly like the
                    # class does.  The registration already declared it (the
                    # merged declaration view has carried ``target`` all along);
                    # a verdict that only names the channel must inherit it
                    # instead of reading as unbound.
                    declared_target=str(declaration.get("target") or ""),
                )
                record = record.model_copy(
                    update={
                        "claim_id": claim_id,
                        "claim_id_source": (
                            "declared"
                            if has_declared_identity
                            else "semantic"
                            if claim_id != preliminary_id
                            and resolved_class
                            and resolved_target
                            else record.claim_id_source
                        ),
                    }
                )
                ledger.records[claim_id] = record
                for ref in record.evidence_refs:
                    ledger.status_by_evidence_ref[ref] = record.status
                    ledger.record_by_evidence_ref[ref] = claim_id
        # Applicability records: which classes a unit can carry, judged by the
        # model with its basis.  They live in the same ledger
        # so "who decided this" has exactly one answer.
        metadata = body.get("metadata")
        for raw in (metadata.get("subagent_usage") if isinstance(metadata, Mapping) else ()) or ():
            if not isinstance(raw, Mapping):
                continue
            task_id = str(raw.get("task_id") or raw.get("subagent_task_id") or "").strip()
            if not task_id:
                continue
            key = f"subagent_usage:{task_id}"
            ledger.records[key] = JudgementRecord(
                claim_id=key,
                record_type="subagent_usage",
                claim_kind=CLAIM_KIND_COVERAGE,
                claim=f"parent decision about sub-agent {task_id}",
                status=STATUS_ACCEPTED,
                decided_by="model",
                decided_at=decided_at,
                subagent_usage=dict(raw),
            )
        if isinstance(metadata, Mapping) and isinstance(metadata.get("skill_contract"), Mapping):
            # Per-turn skill contract: the model states what it
            # was required, recommends (with basis), loads, and rejects (with
            # reason).  Recorded in the same ledger so "who decided" has one
            # answer and the readings can be derived from recorded facts.
            contract_key = f"skill_contract:{task_id or 'task'}:{len(ledger.records)}"
            ledger.records[contract_key] = JudgementRecord(
                claim_id=contract_key,
                record_type="skill_contract",
                claim_kind=CLAIM_KIND_COVERAGE,
                claim="skill contract for this turn",
                status=STATUS_ACCEPTED,
                decided_by=str(metadata["skill_contract"].get("decided_by") or "model"),
                decided_at=decided_at,
                skill_contract=dict(metadata["skill_contract"]),
            )
        for raw in (metadata.get("applicability_records") if isinstance(metadata, Mapping) else ()) or ():
            if not isinstance(raw, Mapping):
                continue
            endpoint = str(raw.get("endpoint") or "")
            name = str(raw.get("name") or "")
            if not endpoint or not name:
                continue
            unit_key = (
                endpoint,
                str(raw.get("method") or "GET").upper(),
                str(raw.get("location") or "").strip().lower(),
                name,
            )
            claim_key = "applicability:" + "|".join(unit_key)
            ledger.records[claim_key] = JudgementRecord(
                claim_id=claim_key,
                record_type="applicability",
                claim_kind=CLAIM_KIND_COVERAGE,
                claim=f"applicability of {unit_key[0]} {unit_key[2]}:{unit_key[3]}",
                status=STATUS_ACCEPTED,
                decided_by=str(raw.get("decided_by") or "model"),
                decided_at=decided_at,
                applicability={**dict(raw), "unit_key": list(unit_key)},
            )
        if isinstance(metadata, Mapping) and metadata.get("source_usage"):
            # which claim leaned on which source.  The model declares it (it is
            # the only party that knows), the ledger records it, and the readings
            # below are derived from what was recorded -- never from a guess about
            # which lookup "probably" belonged to which claim.
            try:
                from .claim_sources import normalize_source_usage

                usage_rows, _unknown = normalize_source_usage(metadata.get("source_usage"))
            except Exception:  # noqa: BLE001 - attribution must never break the ledger
                usage_rows = []
            if usage_rows:
                usage_key = f"source_usage:{task_id or 'task'}:{len(ledger.records)}"
                ledger.records[usage_key] = JudgementRecord(
                    claim_id=usage_key,
                    record_type="claim_source",
                    claim_kind=CLAIM_KIND_COVERAGE,
                    claim="which source each claim of this turn leaned on",
                    status=STATUS_ACCEPTED,
                    decided_by="model",
                    decided_at=decided_at,
                    source_usage=tuple(usage_rows),
                )
    return ledger


def summarize(ledger: JudgementLedger) -> dict[str, Any]:
    """Counts used by the report header and the console."""

    return _summarize_impl(ledger)


#: Per-engagement ledger cache.  The ledger is a pure function of the event
#: stream, but the report, the channel projection and the high-risk gate all
#: build it in the same turn -- re-walking thousands of events three times is
#: wasted work on long runs.  The cache key includes the last event id so a new
#: event always invalidates it (a stale verdict would be far worse than the cost).
_LEDGER_CACHE: dict[str, tuple[str, "JudgementLedger"]] = {}
_LEDGER_CACHE_MAX_ENTRIES = 32


def _last_event_marker(events: Sequence[Any]) -> str:
    for event in reversed(tuple(events)):
        marker = (
            getattr(event, "event_id", None)
            if not isinstance(event, Mapping)
            else event.get("event_id")
        )
        if marker:
            return str(marker)
    return f"count:{len(events)}"


def engagement_id_from_events(events: Sequence[Any]) -> str:
    """First non-empty engagement id in the stream ('' when there is none)."""

    for event in events:
        value = (
            getattr(event, "engagement_id", None)
            if not isinstance(event, Mapping)
            else event.get("engagement_id")
        )
        if value:
            return str(value)
    return ""


def ledger_for_events_cached(
    engagement_id: str,
    events: Sequence[Any],
) -> JudgementLedger:
    """Build (or reuse) the ledger for one engagement.

    Callers that already hold the event stream should use this instead of
    :func:`ledger_from_events`; the result is identical, only the repeated walk
    is avoided.
    """

    key = str(engagement_id or "")
    marker = _last_event_marker(events)
    # Only cache a stream we can identify: a missing engagement id or a stream
    # without event ids cannot be told apart from another one, and a wrong
    # verdict is far worse than the extra walk.
    if not key or marker.startswith("count:"):
        return ledger_from_events(tuple(events))
    cached = _LEDGER_CACHE.get(key)
    if cached is not None and cached[0] == marker:
        return cached[1]
    ledger = ledger_from_events(tuple(events))
    if len(_LEDGER_CACHE) >= _LEDGER_CACHE_MAX_ENTRIES:
        _LEDGER_CACHE.pop(next(iter(_LEDGER_CACHE)), None)
    _LEDGER_CACHE[key] = (marker, ledger)
    return ledger


def _summarize_impl(ledger: JudgementLedger) -> dict[str, Any]:
    """Counts used by the report header and the console."""

    counts = {status: 0 for status in TERMINAL_STATUSES}
    kind_counts = {kind: 0 for kind in CLAIM_KINDS}
    applicability_records = [
        record for record in ledger.records.values() if record.record_type == "applicability"
    ]
    skill_contracts = [
        record for record in ledger.records.values() if record.record_type == "skill_contract"
    ]
    source_usage_records = [
        record for record in ledger.records.values() if record.record_type == "claim_source"
    ]
    recommended = [
        item
        for record in skill_contracts
        for item in ((record.skill_contract or {}).get("recommended") or ())
        if isinstance(item, Mapping)
    ]
    rejected = [
        item
        for record in skill_contracts
        for item in ((record.skill_contract or {}).get("rejected") or ())
        if isinstance(item, Mapping)
    ]
    narrowed = [
        record for record in applicability_records if (record.applicability or {}).get("narrowed")
    ]
    narrowed_justified = [
        record
        for record in narrowed
        # one fact, one reading.  This used to be "the reason string is
        # non-empty" while the report derived the same ratio from a keyword list
        # over the model's prose, so the two surfaces could disagree about the
        # same run.  Both now ask the single structural predicate.
        if narrowing_justified(
            narrowed=(record.applicability or {}).get("narrowed") or (),
            reason=(record.applicability or {}).get("reason") or "",
            basis=(record.applicability or {}).get("basis") or (),
        )
    ]
    accepted_by_class: dict[str, int] = {}
    claims_by_class: dict[str, int] = {}
    #: Accepted *finding* claims the report may not publish, because the claim is
    # not bound to a target or to evidence.  Without these two readings an
    #: accepted-then-dropped finding is indistinguishable from "the run found
    # nothing": measured on eng_accept_20260917_dvwa_full_r22 the report published
    #: 0 confirmed rows while the ledger held 34 accepted claims, and no number
    #: said how many of those were dropped or why.
    accepted_finding_dropped = 0
    accepted_finding_dropped_reasons: dict[str, int] = {}
    observation_claims_with_class: dict[str, int] = {}
    #: class -> {missing reason: count} over that class's *finding* claims.  A
    #: coverage row that reads "attempted, 0 accepted" with no reason is not a
    # reading an operator can act on; measured on r22 the five attempted classes
    #: carried `detail=""` while the ledger knew exactly why (one claim never got
    #: a platform judgement, one was judged inconclusive for want of a
    #: counterexample).  The reason vocabulary is the ledger's own.
    missing_reasons_by_class: dict[str, dict[str, int]] = {}
    claims_by_node: dict[str, int] = {}
    claims_without_node = 0
    missing_counter: dict[str, int] = {}
    # how often the model stated a mechanism of its own (``other:<name>``), and
    #: which ones.  This is the reading that shows the vocabulary is a vocabulary and not
    #: a cage: zero on every run would mean the list is doing the deciding.
    custom_shape_used = 0
    custom_shape_names: dict[str, int] = {}
    registration_records = [
        record for record in ledger.records.values() if is_registration_source(record.source)
    ]
    for record in ledger.records.values():
        counts[record.status] = counts.get(record.status, 0) + 1
        kind_counts[record.claim_kind] = kind_counts.get(record.claim_kind, 0) + 1
        if record.custom_shape_used:
            custom_shape_used += 1
            custom_shape_names[record.custom_shape] = (
                custom_shape_names.get(record.custom_shape, 0) + 1
            )
        if record.claim_class:
            _normalized_class = normalize_class_name(record.claim_class)
            # only a *finding* claim counts as "this class has been claimed".
            # An observation that happens to carry a class-ish string (r21 recorded
            # "technology" and "skill_selection" on observation rows) used to mark
            # that class as tried, which is how a coverage reading can quietly say
            # "covered" about something nobody tried.  Observations keep their own
            # count so nothing is hidden.
            if record.claim_kind == CLAIM_KIND_FINDING:
                if record.missing:
                    bucket = missing_reasons_by_class.setdefault(_normalized_class, {})
                    for item in record.missing:
                        bucket[item] = bucket.get(item, 0) + 1
                # Keyed by the canonical spelling: the record keeps the model's own word
                # for audit, but "how many claims does this class have" has one class per
                # key, or a coverage row reads "attempted, no claims" while the claim sits
                # under the other spelling of the same class.
                claims_by_class[_normalized_class] = claims_by_class.get(_normalized_class, 0) + 1
                if record.accepted_finding:
                    accepted_by_class[_normalized_class] = (
                        accepted_by_class.get(_normalized_class, 0) + 1
                    )
                elif record.accepted:
                    gap = record.accepted_finding_gap
                    if gap:
                        accepted_finding_dropped += 1
                        accepted_finding_dropped_reasons[gap] = (
                            accepted_finding_dropped_reasons.get(gap, 0) + 1
                        )
            elif record.claim_kind == CLAIM_KIND_OBSERVATION:
                observation_claims_with_class[record.claim_class] = (
                    observation_claims_with_class.get(record.claim_class, 0) + 1
                )
        # F40 (AS-11): which layer spoke.  A count, not a gate: Stage-1 records have
        # no Host node, and the reading is here so a Host verdict that lost its node
        # is visible instead of invisible.
        if record.node_id:
            claims_by_node[record.node_id] = claims_by_node.get(record.node_id, 0) + 1
        elif record.record_type == "judgement":
            claims_without_node += 1
        for item in record.missing:
            missing_counter[item] = missing_counter.get(item, 0) + 1
    try:
        from .claim_sources import summarize_source_usage

        source_readings = summarize_source_usage(
            row
            for record in source_usage_records
            for row in (record.source_usage or ())
            if isinstance(row, Mapping)
        )
    except Exception:  # noqa: BLE001 - a reading must never break the summary
        source_readings = {}
    return {
        "schema_version": LEDGER_SCHEMA_VERSION,
        "claim_count": len(ledger.records),
        # the escape hatch in use.  A run where every verdict uses a listed shape is
        # not a failure -- but zero across many runs means the list is deciding.
        "custom_shape_used_count": custom_shape_used,
        "custom_shape_names": dict(custom_shape_names),
        # per-claim source attribution.  ``claims_without_source_reason`` is
        # the one that must go to zero: a claim that used no source is fine, an
        # unexplained one is not.
        "claim_source_record_count": len(source_usage_records),
        **source_readings,
        # Openings: every channel the orchestrator opens
        # gets a record at birth, so "how many channels were never adjudicated"
        # is a ledger count instead of a missing row in another projection.
        "registration_claim_count": len(registration_records),
        # F91 (2026-09-17 external review): how often the *class's own standard*
        # is what keeps a claim at needs_evidence.  Kept separate from the
        # missing-counter so a reader can tell "the judge found the evidence
        # insufficient" from "the producer never declared a shape at all".
        "judge_standard_gap_count": sum(
            1
            for record in ledger.records.values()
            if MISSING_INSUFFICIENT_SHAPE in record.missing
            or MISSING_EVIDENCE_SHAPE_UNSTATED in record.missing
        ),
        "insufficient_evidence_shape_count": sum(
            1
            for record in ledger.records.values()
            if MISSING_INSUFFICIENT_SHAPE in record.missing
        ),
        "registered_unjudged_claim_count": sum(
            1 for record in registration_records if record.status == STATUS_NOT_ATTEMPTED
        ),
        "registered_unclassified_claim_count": sum(
            1
            for record in registration_records
            if record.claim_class in {"", UNCLASSIFIED}
        ),
        "applicability_record_count": len(applicability_records),
        "skill_contract_turn_count": len(skill_contracts),
        "recommended_skill_count": len(recommended),
        "recommended_with_basis_ratio": (
            round(
                sum(1 for item in recommended if str(item.get("basis") or "").strip())
                / len(recommended),
                4,
            )
            if recommended
            else 1.0
        ),
        "rejected_skill_count": len(rejected),
        "rejected_with_reason_ratio": (
            round(
                sum(1 for item in rejected if str(item.get("reason") or "").strip())
                / len(rejected),
                4,
            )
            if rejected
            else 1.0
        ),
        "zero_skill_contract_turns": not skill_contracts,
        "model_authored_unit_count": len(applicability_records),
        "narrowed_unit_count": len(narrowed),
        "narrowed_with_reason_ratio": (
            round(len(narrowed_justified) / len(narrowed), 4) if narrowed else 1.0
        ),
        # True when the run produced no applicability record at all: the caller
        # combines this with its unit count to decide whether the model was in
        # the loop (report/self-audit do exactly that).
        "zero_model_units_run": not applicability_records,
        "skipped_entry_count": ledger.skipped_entry_count,
        "judgement_record_count": sum(
            1 for record in ledger.records.values() if record.record_type == "judgement"
        ),
        "declared_claim_id_count": sum(
            1
            for record in ledger.records.values()
            if record.record_type == "judgement"
            and record.claim_id_source == "declared"
        ),
        "semantic_claim_count": sum(
            1
            for record in ledger.records.values()
            if record.record_type == "judgement"
            and record.claim_id_source == "semantic"
        ),
        "hash_fallback_claim_count": sum(
            1
            for record in ledger.records.values()
            if record.record_type == "judgement"
            and record.claim_id_source == "hashed"
        ),
        "finding_claim_count": kind_counts.get(CLAIM_KIND_FINDING, 0),
        "observation_claim_count": kind_counts.get(CLAIM_KIND_OBSERVATION, 0),
        "coverage_claim_count": kind_counts.get(CLAIM_KIND_COVERAGE, 0),
        # A finding without a class cannot be accepted or published.  An
        # observation/coverage row without a class is legitimate: it records
        # that something exists, not that a vulnerability mechanism was proved.
        # Keep this separate from the all-record missing counter so quality
        # gates do not turn a valid observation into a finding defect.
        "finding_class_unstated_count": sum(
            1
            for record in ledger.records.values()
            if record.claim_kind == CLAIM_KIND_FINDING
            and not record.claim_class
        ),
        "accepted_finding_claim_count": sum(
            1 for record in ledger.records.values() if record.accepted_finding
        ),
        # The other half of the same fact: accepted findings that are *not*
        # publishable, with the structural reason.  ``accepted_finding_claim_count
        # == 0`` alone cannot tell "nothing was accepted" from "everything
        # accepted was unbound".
        "accepted_finding_dropped_count": accepted_finding_dropped,
        "accepted_finding_dropped_reasons": dict(
            sorted(accepted_finding_dropped_reasons.items(), key=lambda item: (-item[1], item[0]))
        ),
        "claims_by_class": dict(sorted(claims_by_class.items())),
        "accepted_claims_by_class": dict(sorted(accepted_by_class.items())),
        # Per-class reasons, so a coverage row can say *why* a class that was
        # attempted produced no accepted claim instead of leaving the cell empty.
        "missing_reasons_by_class": {
            class_name: dict(sorted(reasons.items(), key=lambda item: (-item[1], item[0])))
            for class_name, reasons in sorted(missing_reasons_by_class.items())
        },
        # observation rows that carry a class-ish string, kept visible rather
        # than counted as coverage.
        "observation_claims_with_class_count": dict(sorted(observation_claims_with_class.items())),
        # F40 (AS-11): the Host node each judgement came from, plus how many came
        # from none at all (Stage-1 turns legitimately have no Host node).
        "claims_by_node": dict(sorted(claims_by_node.items())),
        "judgement_claims_without_node_count": claims_without_node,
        "accepted_claim_count": counts.get(STATUS_ACCEPTED, 0),
        "needs_evidence_claim_count": counts.get(STATUS_NEEDS_EVIDENCE, 0),
        "refuted_claim_count": counts.get(STATUS_REFUTED, 0),
        "inconclusive_claim_count": counts.get(STATUS_INCONCLUSIVE, 0),
        "not_attempted_claim_count": counts.get(STATUS_NOT_ATTEMPTED, 0),
        "missing_reasons": dict(sorted(missing_counter.items(), key=lambda item: (-item[1], item[0]))),
        "readable": json.dumps(counts, sort_keys=True),
    }
