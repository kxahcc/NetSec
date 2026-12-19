"""The acceptance-side self-review gate.

A verdict is a claim about *why* the evidence means what it says.  Until now the
judge wrote one and the platform either took it or not: nothing asked the model
what else could explain the same bytes.  That is the one question a
counter-hypothesis pass exists to ask, and ``agent_execution.py`` already declares
``reflection_on_failure`` for the proof nodes -- the loop had reflection for
*failures* and nothing for *acceptances*.

Two properties keep this a review and not a second vote:

* **it can only downgrade.**  An accepted row without a ruled-out
  counter-hypothesis becomes ``needs_evidence``.  Nothing in this module can turn
  a non-accepted row into an accepted one, so a "review" cannot be used to restate
  a verdict until it sticks.
* **it is bounded and explicit.**  A *missing* review is recorded separately from
  a review that could not exclude the alternative, because the two need different
  repairs: the first is "answer the question", the second is "go get the missing
  observation".

The accepted statuses are the ones the rest of the platform already reads
(``accepted`` / ``supported`` / ``valid`` / ``completed`` / ``verified`` /
``proven``), so the gate speaks the same vocabulary as the ledger.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

#: Accepted rows that came back without a review at all -- re-askable.
SELF_REVIEW_MISSING = "self_review_missing"
#: A counter-hypothesis the model itself could not exclude -- the row is not a
#: confirmation, and the gap it named is the repair target.
COUNTER_HYPOTHESIS_UNRESOLVED = "counter_hypothesis_unresolved"

_ACCEPTED_STATUSES = frozenset(
    {"accepted", "supported", "valid", "completed", "verified", "proven", "confirmed"}
)
_TRUTHY = frozenset({"true", "yes", "1", "ruled_out", "excluded", "excluded_all"})
_OBSERVATION_SHAPES = frozenset(
    {
        "surface_observation",
        "service_observation",
        "technology_context",
        "auth_surface",
        "unauthenticated_reachable",
        "response_bound",
        "version_association",
    }
)
_OBSERVATION_KINDS = frozenset({"observation", "context"})


def _review(row: Mapping[str, Any]) -> Mapping[str, Any] | None:
    for key in ("self_review", "counter_hypothesis_review", "self_check"):
        value = row.get(key)
        if isinstance(value, Mapping):
            return value
    return None


def _structured_review(row: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """A review already encoded by a differential/static-exposure evidence shape.

    The gate asks what else could explain the same bytes.  For a request-pair
    proof, the model's own baseline and mutated response answer that question
    structurally; for an unauthenticated static-source read, the HTTP status,
    authentication flag and source markers do.  Requiring the same fact again as
    prose caused real target evidence to be downgraded repeatedly.
    """

    shape = row.get("shape")
    if not isinstance(shape, Mapping):
        return None
    shape_name = str(
        shape.get("evidence_shape") or shape.get("type") or ""
    ).strip().lower()
    if shape_name == "differential_response":
        baseline = str(shape.get("baseline") or "").strip()
        mutated = str(shape.get("mutated") or "").strip()
        difference = str(
            shape.get("observable_difference") or shape.get("difference") or ""
        ).strip()
        if baseline and mutated and difference:
            return {
                "counter_hypothesis": (
                    "A non-differential response explains the observed bytes; "
                    "the recorded baseline/mutated pair and observable difference "
                    "rule that alternative out."
                ),
                "ruled_out": True,
            }
    if shape_name == "static_file_exposure":
        status = shape.get("status")
        authentication_required = shape.get("authentication_required")
        markers = _missing_parts(shape.get("content_markers"))
        unauthenticated = authentication_required is False or str(
            authentication_required
        ).strip().lower() in {"false", "no", "0"}
        if (
            str(status).strip() == "200"
            and unauthenticated
            and markers
        ):
            return {
                "counter_hypothesis": (
                    "An authenticated or ordinary application response explains "
                    "the bytes; the unauthenticated 200 plus source markers rule "
                    "that alternative out."
                ),
                "ruled_out": True,
            }
    return None


def _ruled_out(review: Mapping[str, Any]) -> bool:
    value = review.get("ruled_out")
    if isinstance(value, bool):
        return value
    text = str(value or "").strip().lower()
    return text in _TRUTHY


def _missing_parts(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    if isinstance(value, (list, tuple, set, frozenset)):
        return [str(item).strip() for item in value if str(item).strip()]
    return []


def _row_label(row: Mapping[str, Any]) -> str:
    for key in ("channel_id", "claim_id", "channel", "ref", "evidence_id"):
        value = str(row.get(key) or "").strip()
        if value:
            return value
    return ""


def _is_observation_row(row: Mapping[str, Any]) -> bool:
    """Whether this accepted row is an observation rather than a proof claim.

    Requiring a counter-hypothesis for a reachability or fingerprint fact turns
    normal context collection into a contract retry. Vulnerability, access,
    control, and impact claims keep the strict review; observations do not.
    """

    shape = str(row.get("shape") or row.get("evidence_shape") or "").strip().lower()
    if shape in _OBSERVATION_SHAPES:
        return True
    kind = str(row.get("claim_kind") or row.get("object_kind") or "").strip().lower()
    if kind in _OBSERVATION_KINDS:
        return True
    level = str(row.get("level") or row.get("evidence_level") or "").strip().lower()
    return level in _OBSERVATION_KINDS


def apply_self_review_gate(
    judgements: Iterable[Mapping[str, Any]],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Gate every accepted judgement on its own counter-hypothesis review.

    Returns the rows (possibly downgraded) and a report a caller can log: how many
    accepted rows carried a review, how many came back without one, how many could
    not rule their alternative out, and which rows need the re-ask.
    """

    gated: list[dict[str, Any]] = []
    report: dict[str, Any] = {
        "checked": 0,
        "reviewed": 0,
        "observation_rows": 0,
        SELF_REVIEW_MISSING: 0,
        COUNTER_HYPOTHESIS_UNRESOLVED: 0,
        "rows_without_review": [],
        "rows_unresolved": [],
    }
    for row in judgements or ():
        item = dict(row) if isinstance(row, Mapping) else {}
        status = str(item.get("status") or item.get("decision") or "").strip().lower()
        if status not in _ACCEPTED_STATUSES:
            # Never promote: anything the model did not accept passes through.
            gated.append(item)
            continue
        if _is_observation_row(item):
            report["observation_rows"] += 1
            gated.append(item)
            continue
        report["checked"] += 1
        review = _review(item) or _structured_review(item)
        if review is None:
            report[SELF_REVIEW_MISSING] += 1
            report["rows_without_review"].append(_row_label(item) or "<unnamed row>")
            item["status"] = "needs_evidence"
            missing = _missing_parts(item.get("missing"))
            for marker in (SELF_REVIEW_MISSING,):
                if marker not in missing:
                    missing.append(marker)
            item["missing"] = missing
            item["reason"] = (
                (str(item.get("reason") or "").strip() + " ").strip()
                + "[self-review: no counter-hypothesis answered for this row]"
            )[:800]
            gated.append(item)
            continue
        if _ruled_out(review):
            report["reviewed"] += 1
            # The review is recorded on the row so the report and the ledger can
            # show *why* the acceptance survived, not just that it did.
            item["self_review"] = {
                "counter_hypothesis": str(review.get("counter_hypothesis") or "").strip()[:400],
                "ruled_out": True,
            }
            gated.append(item)
            continue
        report[COUNTER_HYPOTHESIS_UNRESOLVED] += 1
        report["rows_unresolved"].append(_row_label(item) or "<unnamed row>")
        item["status"] = "needs_evidence"
        missing = _missing_parts(item.get("missing"))
        for part in (*_missing_parts(review.get("missing")), COUNTER_HYPOTHESIS_UNRESOLVED):
            if part not in missing:
                missing.append(part)
        item["missing"] = missing
        item["reason"] = (
            (str(item.get("reason") or "").strip() + " ").strip()
            + "[self-review: counter_hypothesis "
            + (str(review.get("counter_hypothesis") or "<unstated>").strip()[:240])
            + " was not ruled out]"
        )[:800]
        item["self_review"] = {
            "counter_hypothesis": str(review.get("counter_hypothesis") or "").strip()[:400],
            "ruled_out": False,
        }
        gated.append(item)
    return gated, report


def merge_self_review_reports(*reports: Mapping[str, Any]) -> dict[str, Any]:
    """One reading for a gate that had to run over two dialects of the same rows.

    The ledger reads a verdict from the ``evidence_judgements`` rows *or* from the
    ``channel_verdicts`` journal the host node contract asks for.  Gating one
    spelling and not the other meant the same decision was asked for its counter-
    hypothesis or not depending on how the model wrote it, so both passes run and the
    reading they return is their sum.  Summing is what keeps the two from drifting
    apart again: a caller that reads ``checked`` cannot tell which spelling produced it.
    """

    merged: dict[str, Any] = {
        "checked": 0,
        "reviewed": 0,
        "observation_rows": 0,
        SELF_REVIEW_MISSING: 0,
        COUNTER_HYPOTHESIS_UNRESOLVED: 0,
        "rows_without_review": [],
        "rows_unresolved": [],
    }
    for report in reports:
        if not isinstance(report, Mapping):
            continue
        for key in (
            "checked",
            "reviewed",
            "observation_rows",
            SELF_REVIEW_MISSING,
            COUNTER_HYPOTHESIS_UNRESOLVED,
        ):
            merged[key] += int(report.get(key) or 0)
        for key in ("rows_without_review", "rows_unresolved"):
            merged[key].extend(str(item) for item in (report.get(key) or ()))
    return merged
