from __future__ import annotations

import importlib
import shutil
import sys
from pathlib import Path
from collections.abc import Iterator
from contextlib import contextmanager
from uuid import uuid4

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))

from netsec_knowledge_service import KnowledgeQuery, KnowledgeRegistry, KnowledgeStatus, KnowledgeSourceType  # noqa: E402
from netsec_knowledge_service import KnowledgeCatalogStore, KnowledgeSourceStatusUpdateRequest, KnowledgeSourceUpsertRequest, KnowledgeTrustLevel  # noqa: E402


def write_knowledge_file(path: Path, *, source_id: str, source_type: str, trust_level: str, title: str, summary: str, body: str) -> Path:
    path.write_text(
        f"""---
schema_version: v2.knowledge/1
source_id: {source_id}
title: {title}
source_type: {source_type}
status: active
trust_level: {trust_level}
summary: {summary}
tags:
  - web
  - stage1
applies_to:
  technologies:
    - generic-web
  services:
    - http
    - https
  vulnerability_families:
    - exposure
  asset_types:
    - subdomain
  stages:
    - web_asset
metadata:
  owner: test
---
{body}
""",
        encoding="utf-8",
    )
    return path


@contextmanager
def disposable_knowledge_root() -> Iterator[Path]:
    root = Path(__file__).resolve().parents[2] / "artifacts" / "test-knowledge" / uuid4().hex
    root.mkdir(parents=True, exist_ok=True)
    try:
        yield root
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_knowledge_registry_loads_sources_and_searches_context(tmp_path: Path) -> None:
    write_knowledge_file(
        tmp_path / "web-intel.md",
        source_id="web-intel-test",
        source_type="builtin",
        trust_level="builtin_reviewed",
        title="Web Intel Test",
        summary="Reviewed guidance for stage 1.",
        body="# Web Intel Test\n\nUse approved Web surface evidence and keep findings target-bound.\n",
    )
    registry = KnowledgeRegistry(tmp_path)

    sources = registry.list_sources()
    response = registry.search(KnowledgeQuery(query="approved web surface evidence"))

    assert [source.source_id for source in sources] == ["web-intel-test"]
    assert response.hits
    assert response.hits[0].source.source_id == "web-intel-test"
    assert response.hits[0].citation.usage_policy.startswith("reviewed knowledge")
    assert response.hits[0].citation.ttl_state == "not_applicable"


def test_knowledge_registry_keeps_untrusted_web_sources_visible_but_separate(tmp_path: Path) -> None:
    write_knowledge_file(
        tmp_path / "web-note.md",
        source_id="web-note-test",
        source_type="web",
        trust_level="network_untrusted",
        title="Web Note",
        summary="Untrusted network reference.",
        body="# Web Note\n\nThis reference came from the network and must stay untrusted.\n",
    )
    registry = KnowledgeRegistry(tmp_path)

    trusted_only = registry.search(
        KnowledgeQuery(query="network reference", include_untrusted=False, source_types=(KnowledgeSourceType.WEB,))
    )
    untrusted_visible = registry.search(
        KnowledgeQuery(query="network reference", include_untrusted=True, source_types=(KnowledgeSourceType.WEB,))
    )

    assert trusted_only.hits == ()
    assert untrusted_visible.hits
    assert untrusted_visible.hits[0].citation.trust_level.value == "network_untrusted"
    assert "do not turn it directly into executable commands" in untrusted_visible.hits[0].citation.usage_policy
    assert all(source.status is KnowledgeStatus.ACTIVE for source in registry.list_sources(include_expired=True))


def test_runtime_knowledge_source_overrides_builtin_duplicate(monkeypatch: pytest.MonkeyPatch) -> None:
    registry_module = importlib.import_module("netsec_knowledge_service.registry")
    with disposable_knowledge_root() as builtin_root, disposable_knowledge_root() as runtime_root:
        write_knowledge_file(
            builtin_root / "web-note.md",
            source_id="web-note-test",
            source_type="builtin",
            trust_level="builtin_reviewed",
            title="Builtin Note",
            summary="Builtin summary.",
            body="# Builtin Note\n\nBuiltin guidance.\n",
        )
        write_knowledge_file(
            runtime_root / "web-note.md",
            source_id="web-note-test",
            source_type="tool_doc",
            trust_level="operator_reviewed",
            title="Runtime Note",
            summary="Runtime summary.",
            body="# Runtime Note\n\nRuntime guidance.\n",
        )
        monkeypatch.setattr(registry_module, "default_knowledge_root", lambda: builtin_root)
        monkeypatch.setattr(registry_module, "default_runtime_knowledge_root", lambda: runtime_root)

        registry = KnowledgeRegistry()
        sources = registry.list_sources(include_expired=True)

        assert len(sources) == 1
        assert sources[0].title == "Runtime Note"
        assert sources[0].path is not None
        assert str(runtime_root) in sources[0].path


def test_knowledge_catalog_store_upserts_statuses_and_reindexes(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-knowledge"
    registry = KnowledgeRegistry(root=tmp_path / "builtin", extra_roots=(runtime_root,))
    store = KnowledgeCatalogStore(runtime_root=runtime_root, registry=registry)

    created = store.upsert_source(
        KnowledgeSourceUpsertRequest(
            actor_id="operator",
            source_id="operator-web-note",
            title="Operator Web Note",
            body="# Operator Web Note\n\nUse approved Web surface evidence and keep sources target-bound.\n",
            source_type="imported_file",
            status="draft",
            trust_level="operator_reviewed",
            summary="Operator-reviewed Web note.",
            tags=("web", "stage1"),
        )
    )
    updated = store.update_source_status(
        "operator-web-note",
        KnowledgeSourceStatusUpdateRequest(actor_id="operator", status="active", reason="publish"),
    )
    catalog = store.list_catalog(statuses=(KnowledgeStatus.ACTIVE,), include_expired=True)
    reindexed = store.reindex()

    assert created.managed is True
    assert created.source.status is KnowledgeStatus.DRAFT
    assert updated.source.status is KnowledgeStatus.ACTIVE
    assert catalog[0].source.source_id == "operator-web-note"
    assert reindexed.source_count >= 1
    assert reindexed.chunk_count >= 1
    assert store.index_snapshot_path.exists()
    assert store.index_snapshot_path.read_text(encoding="utf-8")
