"""Cold-start snapshot for the knowledge catalog.

Building ``list_catalog`` from scratch re-reads and re-chunks the whole
Markdown corpus (measured 15.7s for 57 sources) on top of parsing the
multi-megabyte ``INDEX.json`` snapshot.  These tests pin down both directions:
a matching signature must reload the sidecar instead of re-parsing, and new or
edited documents must still show up immediately.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge"))

from netsec_knowledge_service import KnowledgeCatalogStore, KnowledgeRegistry, KnowledgeStatus  # noqa: E402
from netsec_knowledge_service import registry as knowledge_registry  # noqa: E402


def _write_source(root: Path, source_id: str, *, body: str, title: str = "Snapshot Source") -> Path:
    directory = root / source_id
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "KNOWLEDGE.md"
    path.write_text(
        "---\n"
        "schema_version: netsec.runtime_v3_knowledge/1\n"
        f"source_id: {source_id}\n"
        f"title: {title}\n"
        "source_type: builtin\n"
        "status: active\n"
        "trust_level: builtin_reviewed\n"
        "summary: Snapshot regression source.\n"
        "---\n"
        f"{body}\n",
        encoding="utf-8",
    )
    return path


def _store(runtime_root: Path, cache_path: Path) -> KnowledgeCatalogStore:
    return KnowledgeCatalogStore(
        runtime_root=runtime_root,
        index_snapshot_path=runtime_root / "INDEX.json",
        catalog_cache_path=cache_path,
        registry=KnowledgeRegistry(root=runtime_root),
    )


def test_knowledge_catalog_snapshot_skips_reparse_when_signature_matches(
    tmp_path: Path,
    monkeypatch,
) -> None:
    runtime_root = tmp_path / "knowledge-sources"
    _write_source(runtime_root, "alpha", body="# Alpha\n\nOriginal body.\n")
    cache_path = tmp_path / "state" / "knowledge-catalog-cache.json"

    reads: list[Path] = []
    original = knowledge_registry.load_knowledge_file

    def counted(path):  # noqa: ANN001, ANN202 - test double
        reads.append(Path(path))
        return original(path)

    monkeypatch.setattr(knowledge_registry, "load_knowledge_file", counted)

    first = _store(runtime_root, cache_path)
    entries = first.list_catalog(statuses=tuple(KnowledgeStatus), include_expired=True)
    assert [entry.source.source_id for entry in entries] == ["alpha"]
    assert len(reads) == 1
    assert cache_path.exists()

    # A new store instance is what a process restart looks like.
    reads.clear()
    second = _store(runtime_root, cache_path)
    entries = second.list_catalog(statuses=tuple(KnowledgeStatus), include_expired=True)
    assert [entry.source.source_id for entry in entries] == ["alpha"]
    assert reads == [], "a matching signature must be served from the sidecar"


def test_knowledge_catalog_snapshot_sees_new_and_edited_documents(tmp_path: Path) -> None:
    runtime_root = tmp_path / "knowledge-sources"
    _write_source(runtime_root, "alpha", body="# Alpha\n\nOriginal body.\n")
    cache_path = tmp_path / "state" / "knowledge-catalog-cache.json"

    _store(runtime_root, cache_path).list_catalog(statuses=tuple(KnowledgeStatus), include_expired=True)

    _write_source(runtime_root, "beta", body="# Beta\n\nAdded later.\n", title="Beta")
    added = _store(runtime_root, cache_path).list_catalog(statuses=tuple(KnowledgeStatus), include_expired=True)
    assert sorted(entry.source.source_id for entry in added) == ["alpha", "beta"]

    _write_source(runtime_root, "beta", body="# Beta\n\nRewritten body.\n", title="Beta Rewritten")
    edited = _store(runtime_root, cache_path).list_catalog(statuses=tuple(KnowledgeStatus), include_expired=True)
    beta = next(entry for entry in edited if entry.source.source_id == "beta")
    assert beta.source.title == "Beta Rewritten"


def test_knowledge_catalog_snapshot_ignores_archived_versions(tmp_path: Path) -> None:
    """A change under ``versions/`` is not a source change and must not rescan."""

    runtime_root = tmp_path / "knowledge-sources"
    _write_source(runtime_root, "alpha", body="# Alpha\n\nOriginal body.\n")
    cache_path = tmp_path / "state" / "knowledge-catalog-cache.json"

    store = _store(runtime_root, cache_path)
    before = store.list_catalog(statuses=tuple(KnowledgeStatus), include_expired=True)
    assert [entry.source.source_id for entry in before] == ["alpha"]

    versions = runtime_root / "alpha" / "versions"
    versions.mkdir(parents=True)
    (versions / "20260101T000000000000Z-1.0.0-deadbeef.md").write_text("archived\n", encoding="utf-8")

    signature_before = store.registry.document_signature()
    refreshed = _store(runtime_root, cache_path)
    after = refreshed.list_catalog(statuses=tuple(KnowledgeStatus), include_expired=True)
    assert refreshed.registry.document_signature() == signature_before
    assert [entry.source.source_id for entry in after] == ["alpha"]
