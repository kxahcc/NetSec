"""How often the model's vocabulary had to be normalised, and how often it was unreadable (F22).

The platform already accepts the dialects a model actually writes -- ``channel`` for
``channel_id``, ``category`` for ``class``, ``verdict`` for ``status``, a bare
``evidence_ref`` string for a list -- and maps ``channel_verdicts`` onto judgements.
What was missing is the *reading*: nothing said whether the contract speaks the
model's language (canonical keys used) or whether every turn needed translation, and
an unreadable row was indistinguishable from a row that was never written.

This module counts, per field and per row:

* ``canonical`` -- the contract's own key carried the value;
* ``alias``     -- a recognised synonym carried it (normalised, semantics unchanged);
* ``missing``   -- neither, so the platform had to fall back (or drop the row).

``rows_illegal`` is the count of rows the ledger cannot read at all (no id or no
status).  Rows like that already go through the bounded contract retry with the
model's own previous output attached (F14) -- the retry lane is the fix, this
reading is how often it is needed.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

#: field -> (canonical key, every accepted synonym).  The canonical key is what the
#: contract asks for; the synonyms are what models write in practice.
FIELD_KEYS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("id", "channel_id", ("claim_id", "channel_id", "channel", "claim", "ref", "finding_id", "work_order_id")),
    ("class", "class", ("class", "category", "vulnerability_class", "vulnerability_type", "class_name")),
    ("status", "status", ("status", "decision", "verdict", "judgement_status", "result")),
    ("evidence", "evidence", ("evidence", "evidence_ref", "evidence_refs", "refs", "proof_refs", "ref")),
)


def _declares_observation(row: Mapping[str, Any]) -> bool:
    """True when the row says what it is: a fact, not a verdict.

    Only ``claim_kind``/``kind`` counts.  ``information_source`` must not be read here:
    the normaliser defaults it to ``observation`` on *every* row, so keying on it would
    legalise a finding that simply forgot to state its verdict (F116).
    """

    return str(row.get("claim_kind") or row.get("kind") or "").strip().lower() == "observation"


def _iter_rows(events: Iterable[Any]) -> Iterable[Mapping[str, Any]]:
    """Every judgement-ish row the ledger would try to read."""

    for event in events or ():
        payload = getattr(event, "payload", None)
        if not isinstance(payload, Mapping):
            continue
        bodies = [payload]
        inner = payload.get("payload")
        if isinstance(inner, Mapping):
            bodies.append(inner)
        for body in bodies:
            for holder in (body, body.get("metadata") if isinstance(body.get("metadata"), Mapping) else {}):
                if not isinstance(holder, Mapping):
                    continue
                for key in ("evidence_judgements", "channel_verdicts", "judgements"):
                    for row in holder.get(key) or ():
                        if isinstance(row, Mapping):
                            yield row


def summarize_dialect(events: Iterable[Any]) -> dict[str, Any]:
    """Normalisation and illegality readings over the recorded judgement rows."""

    events = tuple(events or ())
    rows = list(_iter_rows(events))
    # F79 (r22): the ledger resolves a row's class from the *declaration* of the
    # same claim id when the verdict does not restate it ("identity is one space;
    # the class travels with it").  This reading counted those rows as
    # ``missing``, so r22 reported "class normalization 0.0 / missing 94" while
    # the ledger itself found only 7 rows whose class nobody had declared -- the
    # reading disagreed with the product it measures.  A row whose class is
    # inherited is normalised (alias), not missing.
    try:
        from .judgement_ledger import _declared_classes_across_events

        declared_classes = _declared_classes_across_events(events)
    except Exception:  # noqa: BLE001 - the reading must survive on its own
        declared_classes = {}
    per_field: dict[str, dict[str, int]] = {
        field: {"canonical": 0, "alias": 0, "missing": 0, "not_applicable": 0}
        for field, _canonical, _keys in FIELD_KEYS
    }
    rows_illegal = 0
    used_aliases: dict[str, int] = {}
    for row in rows:
        illegal = False
        for field, canonical, keys in FIELD_KEYS:
            carrier = ""
            for key in keys:
                value = row.get(key)
                if isinstance(value, (list, tuple, set)) and not value:
                    continue
                if value not in (None, "", [], {}):
                    carrier = key
                    break
            if not carrier:
                # F79 (r22): a row that declares itself an *observation* has no
                # class by design -- "Root redirects to the login page" is a
                # fact, not a vulnerability class.  Counting those as "missing
                # class" made r22 read `class normalization 0.0 / missing 94`
                # while the ledger itself found seven rows nobody had classed.
                if field == "class":
                    declared_kind = str(
                        row.get("claim_kind") or row.get("kind") or ""
                    ).strip().lower()
                    source = str(row.get("information_source") or "").strip().lower()
                    if declared_kind == "observation" or source == "observation":
                        per_field[field]["not_applicable"] += 1
                        continue
                if field == "class":
                    claim_id = ""
                    for key in (
                        "claim_id",
                        "channel_id",
                        "channel",
                        "channel_finding_id",
                        "finding_id",
                        "work_order_id",
                        "ref",
                    ):
                        value = row.get(key)
                        if value not in (None, "", [], {}):
                            claim_id = str(value).strip()
                            break
                    inherited = str(
                        ((declared_classes.get(claim_id) or {}) if claim_id else {}).get("category")
                        or ""
                    ).strip()
                    if inherited:
                        per_field[field]["alias"] += 1
                        used_aliases["declared_by_registration"] = (
                            used_aliases.get("declared_by_registration", 0) + 1
                        )
                        continue
                if field == "status" and _declares_observation(row):
                    # F116 (2026-09-18): the mirror of F79.  A row that declares itself
                    # an observation states a fact ("the login wall exists and answers"),
                    # so it has no verdict by design.  Counting those as unreadable made
                    # the reading say the model could not speak the contract -- measured
                    # on the controlled run, 18 of 36 illegal rows were exactly this,
                    # and every one was an observation row.
                    per_field[field]["not_applicable"] += 1
                    continue
                per_field[field]["missing"] += 1
                if field in {"id", "status"}:
                    illegal = True
                continue
            if carrier == canonical:
                per_field[field]["canonical"] += 1
            else:
                per_field[field]["alias"] += 1
                used_aliases[carrier] = used_aliases.get(carrier, 0) + 1
        if illegal:
            rows_illegal += 1

    def _rate(canonical: int, alias: int) -> float:
        total = canonical + alias
        return round(alias / total, 4) if total else 0.0

    rows_seen = len(rows)
    return {
        "dialect_rows_seen": rows_seen,
        "dialect_by_field": per_field,
        "dialect_normalization_rate": {
            field: _rate(per_field[field]["canonical"], per_field[field]["alias"])
            for field, _canonical, _keys in FIELD_KEYS
        },
        "dialect_aliases_used": dict(sorted(used_aliases.items(), key=lambda item: (-item[1], item[0]))),
        "dialect_rows_illegal": rows_illegal,
        "dialect_illegal_rate": round(rows_illegal / rows_seen, 4) if rows_seen else 0.0,
        "dialect_readable": (
            f"rows={rows_seen} illegal={rows_illegal} "
            + " ".join(
                f"{field}:alias={per_field[field]['alias']}/missing={per_field[field]['missing']}"
                + (
                    f"/n_a={per_field[field]['not_applicable']}"
                    if per_field[field]["not_applicable"]
                    else ""
                )
                for field, _canonical, _keys in FIELD_KEYS
            )
            if rows_seen
            else "no judgement rows recorded"
        ),
    }
