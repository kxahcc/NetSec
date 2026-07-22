from __future__ import annotations

from agent.core.knowledge import _build_query


def test_agent_knowledge_query_keeps_free_text_out_of_metadata_tags() -> None:
    query = _build_query(
        query="approved web surface evidence unrelated runtime token",
        state=None,
        max_results=3,
        include_untrusted=False,
        include_expired=False,
    )

    assert query.query == "approved web surface evidence unrelated runtime token"
    assert query.tags == ()
