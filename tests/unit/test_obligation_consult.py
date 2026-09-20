"""Consulting the run's own corpora while proving one obligation.

The proof's model may ask what this run already knows before it chooses a request.  The
reading has to say which corpus it read, what came back, and -- when nothing came back --
*why*, because "we looked and there was nothing" and "nobody looked" are different facts
about the run.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))
sys.path.insert(0, str(ROOT / "services" / "knowledge-service"))
sys.path.insert(0, str(ROOT / "services" / "skill-service"))

from netsec_control_plane.obligation_consult import (  # noqa: E402
    MAX_CONSULT_HITS,
    consult,
    consultation_reading,
)


class _Skill:
    def __init__(self, name: str, *, title: str = "", summary: str = "") -> None:
        self.name = name
        self.title = title
        self.summary = summary


class _SkillRegistry:
    def __init__(self, rows: list[tuple]) -> None:
        self.rows = rows
        self.calls: list[dict] = []

    def search(self, query, *, max_results=10, include_disabled=False, include_experience=False):  # noqa: ANN001, ANN202, ARG002
        self.calls.append({"query": query, "max_results": max_results, "include_experience": include_experience})
        return tuple(self.rows[:max_results])


class _Chunk:
    def __init__(self, chunk_id: str, title: str, text: str) -> None:
        self.chunk_id = chunk_id
        self.title = title
        self.text = text


class _Source:
    def __init__(self, source_id: str, title: str) -> None:
        self.source_id = source_id
        self.title = title


class _Citation:
    def __init__(self, citation_id: str) -> None:
        self.citation_id = citation_id


class _Hit:
    def __init__(self, source, chunk, score: int, citation) -> None:  # noqa: ANN001
        self.source = source
        self.chunk = chunk
        self.score = score
        self.citation = citation


class _KnowledgeRegistry:
    def __init__(self, hits: list) -> None:
        self.hits = hits
        self.queries: list = []

    def search(self, query):  # noqa: ANN001, ANN202
        self.queries.append(query)
        return type("R", (), {"hits": tuple(self.hits)})()


def test_a_skill_search_returns_the_catalog_rows_the_model_asked_for() -> None:
    registry = _SkillRegistry(
        [
            (_Skill("wstg-inpv-05", title="SQL injection", summary="test a parameter in the query"), 30, ("phrase:name",)),
            (_Skill("sqli-blind", title="Blind SQLi", summary="boolean and time based"), 12, ("term",)),
        ]
    )

    reading = consult(kind="skill", query="sqli", skill_registry=registry)

    assert reading["hit_count"] == 2 and reading["miss"] == ""
    assert reading["hits"][0]["id"] == "wstg-inpv-05"
    assert reading["hits"][0]["title"] == "SQL injection"
    assert reading["hits"][0]["score"] == 30
    # Experience drafted by earlier runs is part of what this run knows.
    assert registry.calls[0]["include_experience"] is True


def test_a_knowledge_search_returns_citable_rows() -> None:
    registry = _KnowledgeRegistry(
        [
            _Hit(
                _Source("owasp-wstg", "OWASP WSTG"),
                _Chunk("c1", "Testing for SQL Injection", "append a quote and read the error"),
                9,
                _Citation("cite-1"),
            )
        ]
    )

    reading = consult(kind="knowledge", query="sql injection", knowledge_registry=registry)

    assert reading["hit_count"] == 1
    assert reading["hits"][0]["id"] == "cite-1"
    assert reading["hits"][0]["source_id"] == "owasp-wstg"
    assert "read the error" in reading["hits"][0]["summary"]
    # The query carries the agent marker the knowledge service uses to authorize reads.
    assert registry.queries[0].from_agent is True


def test_no_match_is_a_named_miss_not_silence() -> None:
    reading = consult(kind="skill", query="nothing like this exists", skill_registry=_SkillRegistry([]))

    assert reading["hits"] == []
    assert reading["hit_count"] == 0
    assert reading["miss"] == "no_match"


def test_a_missing_corpus_says_which_one_is_missing() -> None:
    assert consult(kind="skill", query="sqli")["miss"] == "corpus_absent:skill"
    assert consult(kind="knowledge", query="sqli")["miss"] == "corpus_absent:knowledge"


def test_an_unknown_corpus_or_an_empty_query_is_refused_by_name() -> None:
    assert consult(kind="intel", query="sqli")["miss"] == "unknown_corpus:intel"
    assert consult(kind="skill", query="   ", skill_registry=_SkillRegistry([]))["miss"] == "empty_query"


def test_a_registry_that_raises_is_a_named_miss_rather_than_a_crash() -> None:
    class _Broken:
        def search(self, *args, **kwargs):  # noqa: ANN002, ANN003, ANN202
            raise RuntimeError("index down")

    reading = consult(kind="skill", query="sqli", skill_registry=_Broken())

    assert reading["hits"] == [] and reading["miss"] == "no_match"


def test_the_hits_are_capped_so_a_consultation_is_not_a_library_dump() -> None:
    registry = _SkillRegistry([(_Skill(f"skill-{index}"), 1, ()) for index in range(MAX_CONSULT_HITS + 5)])

    reading = consult(kind="skill", query="x", skill_registry=registry, limit=3)

    assert len(reading["hits"]) == 3


def test_the_recorded_reading_carries_the_obligation_and_the_miss() -> None:
    reading = consult(kind="knowledge", query="sqli", knowledge_registry=_KnowledgeRegistry([]))

    payload = consultation_reading(reading, obligation_id="obligation:web:endpoint:http://h/x::::sqli")

    assert payload["schema_version"] == "netsec.obligation_consultation/1"
    assert payload["obligation_id"].endswith("::::sqli")
    assert payload["kind"] == "knowledge"
    assert payload["hit_count"] == 0
    assert payload["miss"] == "no_match"
    assert payload["hit_ids"] == []

def test_the_consultation_records_how_good_the_hits_were() -> None:
    """Five weak neighbours and five real answers read the same without the score.

    Measured 2026-09-19 on the first full acceptance run: an access-control question was
    answered with compliance documents and a mobile-platform tactic, and the recorded
    consultation carried only their ids -- nothing said the library had nothing on the
    question, so the run looked like a library that answered it.
    """

    registry = _SkillRegistry(
        [
            (_Skill("weak", title="Compliance programme management"), 1, ["title"]),
            (_Skill("strong", title="Access control testing"), 9, ["title"]),
        ]
    )

    reading = consult(kind="skill", query="access control", skill_registry=registry)
    recorded = consultation_reading(reading, obligation_id="obligation:a")

    # Rank travels with the row (the corpus's own numbers are not comparable across
    # queries, and a raw integer is not a reading anybody can act on), and the recorded
    # event carries the same spread so a later reader can tell an answered question from
    # nearest neighbours.
    assert [row["rank"] for row in reading["hits"]] == [1, 2]
    assert reading["hits"][0]["id"] == "strong", "rank 1 is the strongest row"
    assert reading["top_score"] == 9 and reading["last_score"] == 1
    assert "not comparable across queries" in reading["score_note"]
    assert recorded["top_score"] == 9 and recorded["last_score"] == 1
    assert recorded["score_note"] == reading["score_note"]

    # Strongest first, in the rows and in the recording: the corpus returned its rows in
    # the order it was handed them, and a reader seeing rank 1 last would be reading a
    # list that does not match its own ranks.
    assert recorded["hit_ids"] == ["strong", "weak"]
    assert recorded["hit_scores"] == [9, 1]
    assert recorded["best_score"] == 9
