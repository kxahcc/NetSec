"""Consulting the run's own corpora while proving one obligation.

Skills and knowledge are equipment that hangs on an obligation (I3): the proof's model may
say "before I pick a request, show me what this run already knows about this class and
this unit", and the answer belongs to that obligation's history rather than to a
background read nobody can trace back.

The corpora are the platform's existing registries.  This module only reads them, so "what
is in the skill library" keeps one answer, and no second search implementation can drift
away from the first.

A miss is a reading, not silence.  "We looked and the corpus had nothing" and "nobody
looked" must not look the same in the run's own history, so every consultation returns
either hits or a named reason it has none.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from typing import Any

#: The corpora a proof may consult on demand.  Named here so the action validator, the
#: prompt and the reading all spell them the same way.
CONSULT_KINDS = ("skill", "knowledge")

#: Which corpora have a body a proof may load after finding it.  A search returns rows;
#: the *method* is the body, and without this step a proof could find the right skill and
#: still never read it -- measured on eng_8de26749375f4715b088: 6 skill searches and 0
#: ``skill_load`` calls, so no methodology reached a single proof.  Documents in the
#: knowledge library are chunks with citations, so they have no single body to load yet;
#: asking for one is a named miss rather than silence.
LOAD_KINDS = ("skill",)

#: How many rows one consultation may bring back.  The point is to inform the next action,
#: not to paste a library into the prompt.
MAX_CONSULT_HITS = 5

#: How much of a loaded body the transcript carries.  A body is bounded so one skill cannot
#: swallow the proof's remaining turns; the reading records the full size either way.
MAX_LOADED_BODY_CHARS = 12000

#: How much of the model's query is kept in the reading.
CONSULT_QUERY_CHARS = 200


def consult(
    *,
    kind: str,
    query: str,
    skill_registry: Any = None,
    knowledge_registry: Any = None,
    limit: int = MAX_CONSULT_HITS,
) -> dict[str, Any]:
    """Search one corpus for one query, or say why nothing came back."""

    normalized_kind = str(kind or "").strip().lower()
    text = " ".join(str(query or "").split())[:CONSULT_QUERY_CHARS]
    reading: dict[str, Any] = {
        "kind": normalized_kind,
        "query": text,
        "hits": [],
        "hit_count": 0,
        "miss": "",
    }
    if normalized_kind not in CONSULT_KINDS:
        reading["miss"] = f"unknown_corpus:{normalized_kind or 'empty'}"
        return reading
    if not text:
        reading["miss"] = "empty_query"
        return reading
    if normalized_kind == "skill":
        if skill_registry is None:
            reading["miss"] = "corpus_absent:skill"
            return reading
        reading["hits"] = _skill_hits(skill_registry, text, limit=limit)
    else:
        if knowledge_registry is None:
            reading["miss"] = "corpus_absent:knowledge"
            return reading
        reading["hits"] = _knowledge_hits(knowledge_registry, text, limit=limit)
    reading["hit_count"] = len(reading["hits"])
    if not reading["hits"]:
        reading["miss"] = "no_match"
        return reading
    # The raw scores are the corpus's own ranking numbers (the knowledge library returns
    # values in the tens of thousands, the skill catalogue returns small ones).  Handing
    # them over as-is left the model and the operator with a number nobody can read:
    # measured on r25 (2026-09-20), every consultation recorded `best_score: 33787` while
    # all five rows were chunks of the one document that answered the question -- and on
    # r23 the same field read ~200 on a query the library had nothing for.  Rank and the
    # spread say the two apart without inventing a threshold: a ranked list where the last
    # row is as strong as the first is a corpus saying "nothing here", and one with a clear
    # winner is a corpus that answered.
    order = sorted(reading["hits"], key=lambda row: int(row.get("score") or 0), reverse=True)
    for position, row in enumerate(order, start=1):
        row["rank"] = position
    # Strongest first: the row the corpus actually matched should be the one the model
    # reads first, and the rank a reader sees should match the order they see.
    reading["hits"] = order
    top = int(order[0].get("score") or 0)
    last = int(order[-1].get("score") or 0)
    reading["top_score"] = top
    reading["last_score"] = last
    reading["score_note"] = (
        "scores rank the rows inside this one query only; they are not a confidence and "
        "are not comparable across queries"
    )
    return reading


def _skill_hits(registry: Any, query: str, *, limit: int) -> list[dict[str, Any]]:
    """Catalog rows for one query: name, title, what it is for, and why it ranked."""

    try:
        # Experience drafted by earlier runs is part of what this run knows, so it is
        # searched too; the approval gate decides what may be *published*, not what a
        # proof may read.
        ranked = registry.search(query, max_results=max(1, int(limit)), include_experience=True)
    except Exception:  # noqa: BLE001 - a failed search is a named miss
        return []
    hits: list[dict[str, Any]] = []
    for entry in ranked:
        skill, score, reasons = entry
        hits.append(
            {
                "id": str(getattr(skill, "name", "") or ""),
                "title": str(getattr(skill, "title", "") or getattr(skill, "name", "") or ""),
                "summary": str(getattr(skill, "summary", "") or "")[:240],
                "score": int(score or 0),
                "why": ",".join(str(reason) for reason in (reasons or ()))[:120],
            }
        )
        if len(hits) >= max(1, int(limit)):
            break
    return hits


def _knowledge_hits(registry: Any, query: str, *, limit: int) -> list[dict[str, Any]]:
    """Chunk rows for one query, with the citation a claim can point back at."""

    from netsec_knowledge_service import KnowledgeQuery  # noqa: PLC0415

    try:
        response = registry.search(
            KnowledgeQuery(query=query, max_results=max(1, int(limit)), from_agent=True)
        )
    except Exception:  # noqa: BLE001 - a failed search is a named miss
        return []
    hits: list[dict[str, Any]] = []
    for hit in tuple(getattr(response, "hits", ()) or ())[: max(1, int(limit))]:
        source = getattr(hit, "source", None)
        chunk = getattr(hit, "chunk", None)
        citation = getattr(hit, "citation", None)
        hits.append(
            {
                "id": str(getattr(citation, "citation_id", "") or getattr(chunk, "chunk_id", "") or ""),
                "source_id": str(getattr(source, "source_id", "") or ""),
                "title": str(getattr(chunk, "title", "") or getattr(source, "title", "") or ""),
                "summary": str(getattr(chunk, "text", "") or "")[:240],
                "score": int(getattr(hit, "score", 0) or 0),
            }
        )
    return hits


def consultation_reading(reading: Mapping[str, Any], *, obligation_id: str) -> dict[str, Any]:
    """The recorded event payload for one consultation (attribution: I3)."""

    hits = [row for row in (reading.get("hits") or ()) if isinstance(row, Mapping)]
    scores = [int(row.get("score") or 0) for row in hits]
    return {
        "schema_version": "netsec.obligation_consultation/1",
        "obligation_id": str(obligation_id or ""),
        "kind": str(reading.get("kind") or ""),
        "query": str(reading.get("query") or ""),
        "hit_count": int(reading.get("hit_count") or 0),
        "hit_ids": [
            str(row.get("id") or "") for row in hits
        ],
        # How *good* the hits were, not only how many: five weak matches and five strong
        # ones read the same otherwise, and a run whose library had nothing on the
        # question looked like a run whose library answered it (measured 2026-09-19: an
        # access-control question returned compliance and mobile-platform documents, and
        # the recorded reading could not say they were weak).
        "hit_scores": scores,
        "best_score": max(scores) if scores else 0,
        # The spread, and the rule for reading it: the recorded reading has to be able to
        # say "the library answered this" or "these were its nearest neighbours" as well as
        # the live one does -- that was the whole complaint about the raw score.
        "top_score": int(reading.get("top_score") or (max(scores) if scores else 0)),
        "last_score": int(reading.get("last_score") or (min(scores) if scores else 0)),
        "score_note": str(reading.get("score_note") or ""),
        "miss": str(reading.get("miss") or ""),
    }


def load_body(
    *,
    kind: str,
    name: str,
    skill_registry: Any = None,
) -> dict[str, Any]:
    """The body of one named row, or a named reason there is none.

    Loading is the second half of consulting: ``consult`` answers "what does this run
    hold about this class", this answers "show me the method".  The registry is the
    platform's existing one, so what a proof can load is exactly what the worker tool
    ``skill_load`` can load -- no second shelf.
    """

    normalized_kind = str(kind or "").strip().lower()
    wanted = " ".join(str(name or "").split())
    reading: dict[str, Any] = {
        "kind": normalized_kind,
        "name": wanted,
        "title": "",
        "body": "",
        "body_chars": 0,
        "miss": "",
    }
    if normalized_kind not in CONSULT_KINDS:
        reading["miss"] = f"unknown_corpus:{normalized_kind or 'empty'}"
        return reading
    if normalized_kind not in LOAD_KINDS:
        reading["miss"] = f"corpus_has_no_body:{normalized_kind}"
        return reading
    if not wanted:
        reading["miss"] = "load_without_a_name"
        return reading
    if skill_registry is None:
        reading["miss"] = "corpus_absent:skill"
        return reading
    try:
        skill = skill_registry.get_skill(wanted)
    except Exception:  # noqa: BLE001 - a name the library does not hold is a named miss
        reading["miss"] = f"skill_not_found:{wanted[:80]}"
        return reading
    body = str(getattr(skill, "body", "") or "")
    reading["title"] = str(getattr(skill, "title", "") or getattr(skill, "name", "") or "")
    reading["body_chars"] = len(body)
    reading["body"] = body[:MAX_LOADED_BODY_CHARS]
    if not body.strip():
        reading["miss"] = "skill_body_empty"
    return reading


def loaded_reading(reading: Mapping[str, Any], *, obligation_id: str) -> dict[str, Any]:
    """The recorded event payload for one load: what was read, not the text itself.

    The corpus keeps the text; the run records that this obligation read this skill, how
    big it was and a hash of it, so "which method did this proof use" is answerable later
    without pasting every body a run ever loaded into its own history.
    """

    body = str(reading.get("body") or "")
    return {
        "schema_version": "netsec.obligation_skill_loaded/1",
        "obligation_id": str(obligation_id or ""),
        "kind": str(reading.get("kind") or ""),
        "name": str(reading.get("name") or ""),
        "title": str(reading.get("title") or ""),
        "body_chars": int(reading.get("body_chars") or 0),
        "body_sha256": hashlib.sha256(body.encode("utf-8")).hexdigest() if body else "",
        "miss": str(reading.get("miss") or ""),
    }
