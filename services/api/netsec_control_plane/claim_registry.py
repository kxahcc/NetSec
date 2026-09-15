"""Declared claim facts: what the orchestrator *opened*, as structured data.

Two design decisions need the same two answers out of the event stream
(review 01 decision 5 -- one ledger keyed by ``channel + class``; review 03
§4.3 -- coverage units):

* **which claims were opened**, so every channel can be looked up in the single
  ledger from the moment it exists instead of being an unjudged blind spot; and
* **what each claim is about** (category, target), as *declared by the producer
  that opened it*.

Before this module the second answer was parsed out of the id string:
``workspace_state._category_for_ref`` held a 30-entry token table that mapped
``work_order:wo-info-disclosure-root-redirect`` to ``open_redirect`` purely
because the substring ``redirect`` appears in it, and mapped every id it did not
recognise to ``other``.  That is the same defect class the hint vocabulary was
deleted for -- a *name* deciding a class -- and it leaked into a criterion
(``required_depth_for`` looks the category up to pick the required depth), so
renaming a claim silently changed how deeply it had to be validated.

The only sources here are the structured objects the producers already write
into the same payload (``metadata.agent_work_orders`` and friends).  Nothing in
this module inspects a name, and an id with no declared facts stays
``unclassified`` until a model or a structured signal says otherwise.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

#: Ref lists that *open* an attack channel.  Single source of truth: the
#: workspace projection seeds channels from exactly these keys and the ledger
#: registers a claim for every id it finds, so the two cannot drift apart.
CHANNEL_REF_KEYS: tuple[str, ...] = (
    "work_order_refs",
    "attack_work_order_refs",
    "l3_candidate_refs",
    "candidate_finding_refs",
    "poc_strategy_refs",
)

#: Ref lists that record a surface observation which still becomes a channel
#: (reachability/access of an endpoint), so the ledger must cover them too.
SURFACE_REF_KEYS: tuple[str, ...] = ("web_existence_refs", "web_access_refs")

REGISTERED_REF_KEYS: tuple[str, ...] = CHANNEL_REF_KEYS + SURFACE_REF_KEYS

#: The category a claim carries when nothing structured declared one.  Explicit
#: and countable: "we opened this and nobody classified it yet" is a fact worth
#: seeing, unlike a guess derived from the id.
UNCLASSIFIED = "unclassified"

#: Suffix of the ledger ``source`` written for an opening.  Consumers use it to
#: tell "the orchestrator opened this" apart from "a judge decided this", which
#: is the difference between bookkeeping and a verdict.
REGISTRATION_SOURCE_SUFFIX = "channel_registration"


def registration_source(event_type: str) -> str:
    return f"{event_type}:{REGISTRATION_SOURCE_SUFFIX}"


def is_registration_source(source: Any) -> bool:
    return str(source or "").endswith(REGISTRATION_SOURCE_SUFFIX)

#: ``(container, list key)`` pairs holding the *objects* a producer emitted.
#: These mirror the key lists ``runner_helpers._structured_refs_from_response``
#: reads when it turns objects into refs, which is what makes an object's id and
#: the ref the same string.
_DECLARED_OBJECT_SOURCES: tuple[tuple[str, str], ...] = (
    ("body", "attack_channels"),
    ("body", "candidates"),
    ("body", "candidate_findings"),
    ("body", "l3_candidates"),
    ("body", "validation_results"),
    ("body", "work_orders"),
    ("body", "attack_work_orders"),
    ("body", "hypotheses"),
    ("metadata", "agent_work_orders"),
    ("metadata", "agent_hypotheses"),
    ("metadata", "candidate_findings"),
)

#: Id resolution mirrors ``runner_helpers._refs_from_object_list`` so an object
#: and its ref resolve to the same string.
_ID_KEYS: tuple[str, ...] = (
    "id",
    "ref",
    "claim_id",
    "channel_id",
    "finding_id",
    "work_order_id",
    "strategy_id",
    "hypothesis_id",
    "candidate_id",
)
_CATEGORY_KEYS: tuple[str, ...] = (
    "category",
    "channel_type",
    "vulnerability_class",
    "class",
    "cwe",
)
_TARGET_KEYS: tuple[str, ...] = (
    "url",
    "target",
    "channel_url",
    "endpoint",
)


def normalize_category(value: Any) -> str:
    """Class vocabulary form (``SQL Injection`` -> ``sql_injection``)."""

    return str(value or "").strip().lower().replace("-", "_").replace(" ", "_")


def _first_text(item: Mapping[str, Any], keys: Iterable[str]) -> str:
    for key in keys:
        value = item.get(key)
        text = str(value or "").strip()
        if text:
            return text
    return ""


def _text_list(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        text = value.strip()
        return (text,) if text else ()
    if isinstance(value, (list, tuple, set, frozenset)):
        return tuple(
            str(entry).strip() for entry in value if str(entry or "").strip()
        )
    return ()


def _declared_objects(body: Mapping[str, Any]) -> Iterable[Mapping[str, Any]]:
    metadata = body.get("metadata") if isinstance(body.get("metadata"), Mapping) else {}
    for container, key in _DECLARED_OBJECT_SOURCES:
        source = body if container == "body" else metadata
        for item in source.get(key) or ():
            if isinstance(item, Mapping):
                yield item


def declared_claim_facts(body: Mapping[str, Any]) -> dict[str, dict[str, str]]:
    """Claim id -> the facts the producer declared about it.

    Later declarations win, so a producer that re-emits an object with a filled
    in category upgrades the earlier, thinner one.
    """

    facts: dict[str, dict[str, str]] = {}
    for item in _declared_objects(body):
        claim_id = _first_text(item, _ID_KEYS)
        if not claim_id:
            continue
        row = facts.setdefault(claim_id, {})
        category = normalize_category(_first_text(item, _CATEGORY_KEYS))
        if category:
            row["category"] = category
        target = _first_text(item, _TARGET_KEYS)
        if target:
            row["target"] = target
        objective = str(
            item.get("objective")
            or item.get("channel_objective")
            or item.get("claim")
            or item.get("summary")
            or ""
        ).strip()
        if objective:
            row["claim"] = objective
    return facts


def registered_claim_ids(body: Mapping[str, Any]) -> dict[str, str]:
    """Every claim this payload opened, mapped to how it was declared.

    The value is ``"declared_object"`` when the payload carries the object that
    declares the facts, and ``"ref"`` when only the id was referenced.  The
    distinction is what lets the coverage reading tell "opened with a category"
    apart from "opened with nothing but an id".
    """

    declared = declared_claim_facts(body)
    out: dict[str, str] = {}
    for key in REGISTERED_REF_KEYS:
        for ref in _text_list(body.get(key)):
            out.setdefault(ref, "declared_object" if ref in declared else "ref")
    for claim_id in declared:
        out.setdefault(claim_id, "declared_object")
    return out


def channel_registrations(body: Mapping[str, Any]) -> tuple[dict[str, str], ...]:
    """One row per opened claim: ``claim_id`` plus its declared facts.

    Ids are returned in a stable order (sorted) so the ledger is a pure function
    of the payload and two identical payloads cannot produce two orderings.
    """

    facts = declared_claim_facts(body)
    rows: list[dict[str, str]] = []
    for claim_id, source in sorted(registered_claim_ids(body).items()):
        declared = facts.get(claim_id) or {}
        rows.append(
            {
                "claim_id": claim_id,
                "category": normalize_category(declared.get("category")) or UNCLASSIFIED,
                "target": str(declared.get("target") or ""),
                "claim": str(declared.get("claim") or ""),
                "source": source,
            }
        )
    return tuple(rows)
