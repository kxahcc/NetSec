"""Did what the run loaded get cited where it decided something? (C15/C16)

Loading a Skill or reading the knowledge base is not the capability layer working --
using it is.  The model already declares ``source_usage`` per claim (F6: skill /
knowledge / online_search / external_mcp, with the query and the outcome), so the
missing reading was the pairing: *this* run loaded three Skills and read nine chunks,
and *none* of its verdicts mention a source.

One module rather than two, because skills and knowledge answer the same question and
the design (review 06) asks for the same shape on both: retrieval -> attribution ->
miss visible.  Misses are read by ``skill_usage`` / ``knowledge_usage``; this adds the
attribution half, so "we retrieved" and "it informed a conclusion" stop being the same
number.
"""

from __future__ import annotations

from typing import Any, Iterable

from .knowledge_usage import build_knowledge_usage
from .skill_usage import build_skill_usage

#: The kind names ``source_usage`` uses (see ``claim_sources.SOURCE_KINDS``).
SKILL_SOURCE_KIND = "skill"
KNOWLEDGE_SOURCE_KIND = "knowledge"
#: Cross-run learning this system produced and an operator approved (C22).
EXPERIENCE_SOURCE_KIND = "experience"


def _source_rows(events: Iterable[Any]) -> list[dict[str, Any]]:
    from .judgement_ledger import ledger_from_events

    ledger = ledger_from_events(tuple(events))
    rows: list[dict[str, Any]] = []
    for record in ledger.records.values():
        for entry in getattr(record, "source_usage", ()) or ():
            if isinstance(entry, dict):
                rows.append(dict(entry))
    return rows


def summarize_capability_attribution(events: Iterable[Any]) -> dict[str, Any]:
    """Loads and retrievals next to the claims that say they leaned on them."""

    recorded = tuple(events)
    skills = build_skill_usage(recorded)
    knowledge = build_knowledge_usage(recorded)
    rows = _source_rows(recorded)

    skills_loaded = int(skills.get("loaded_count") or 0)
    knowledge_read = int(knowledge.get("matched_count") or 0)
    citing_skill = 0
    citing_knowledge = 0
    citing_experience = 0
    for row in rows:
        sources = {str(item) for item in (row.get("sources") or ())}
        if SKILL_SOURCE_KIND in sources:
            citing_skill += 1
        if KNOWLEDGE_SOURCE_KIND in sources:
            citing_knowledge += 1
        if EXPERIENCE_SOURCE_KIND in sources:
            citing_experience += 1

    def _ratio(cited: int, loaded: int) -> float:
        """Share of the run's *loads* that ended in at least one citing claim.

        Deliberately capped at 1 and named for what it is: the numerator counts claims
        and the denominator counts loads, so it answers "did use follow loading", not
        "how many of these Skills were used".  A per-name ratio would need the model to
        name the Skill in its source row, which is a contract change this reading does
        not need.
        """

        if loaded <= 0:
            return 0.0
        return round(min(1.0, cited / loaded), 4)

    gap = ""
    if (skills_loaded or knowledge_read) and not (
        citing_skill or citing_knowledge or citing_experience
    ):
        # The shape that used to look identical to "the capability layer worked":
        # retrievals happened, nothing cites them.
        gap = "loaded_but_never_cited"
    return {
        "skills_loaded_count": skills_loaded,
        "knowledge_retrieved_count": knowledge_read,
        "claims_citing_skill_source_count": citing_skill,
        "claims_citing_knowledge_source_count": citing_knowledge,
        # C22: "the learned pattern informed this claim" -- the reuse reading.
        "claims_citing_experience_source_count": citing_experience,
        "skills_loaded_and_used_ratio": _ratio(citing_skill, skills_loaded),
        "knowledge_retrieved_and_used_ratio": _ratio(citing_knowledge, knowledge_read),
        "capability_attribution_gap": gap,
        "capability_attribution_readable": (
            f"skills_loaded={skills_loaded} knowledge_read={knowledge_read} "
            f"claims_citing_skill={citing_skill} claims_citing_knowledge={citing_knowledge} "
            f"claims_citing_experience={citing_experience}"
            + (f" gap={gap}" if gap else "")
        ),
    }
