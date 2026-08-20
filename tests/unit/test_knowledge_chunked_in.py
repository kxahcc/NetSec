from __future__ import annotations

from sqlalchemy import column

from netsec_knowledge_service.sql_store import _IN_PARAM_CHUNK_SIZE, _chunked_in


def _in_values(expr):
    if hasattr(expr, "clauses"):
        return [item.right.value for item in expr.clauses]
    return [expr.right.value]


def test_chunked_in_splits_large_lists_under_parameter_limit():
    column_ref = column("chunk_id")
    clause = _chunked_in(column_ref, list(range(_IN_PARAM_CHUNK_SIZE * 3 + 7)))
    # or_ of ceil(15007/5000) = 4 chunks
    assert len(clause.clauses) == 4
    for chunk in clause.clauses:
        assert len(chunk.right.value) <= _IN_PARAM_CHUNK_SIZE


def test_chunked_in_handles_empty_and_none():
    column_ref = column("chunk_id")
    empty = _chunked_in(column_ref, [])
    assert "chunk_id != chunk_id" in str(empty.compile())
    filtered = _chunked_in(column_ref, [None, "a", "a", "b"])
    values = _in_values(filtered)
    assert values == [["a", "b"]]