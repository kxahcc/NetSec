from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))

from netsec_knowledge_service import KnowledgeQuery, KnowledgeRegistry, KnowledgeStatus, KnowledgeSourceType  # noqa: E402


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
