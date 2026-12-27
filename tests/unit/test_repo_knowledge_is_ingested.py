"""A repository knowledge file has to reach the library a run can search (C.80h).

Measured 2026-09-19: `POST /knowledge:reindex` left `source_count` at 57 while the
repository held three Markdown sources; only a hand upload of the same file made the
catalog list 58.  A run's ``consult(kind=knowledge)`` sees the catalog and nothing else, so
an un-ingested file is inert -- and the deploy is where that has to be fixed, because the
next person to add a knowledge source will do exactly what the last one did.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_SPEC = importlib.util.spec_from_file_location(
    "sync_repo_knowledge", ROOT / "deploy" / "scripts" / "kali" / "sync_repo_knowledge.py"
)
assert _SPEC is not None and _SPEC.loader is not None
sync = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = sync
_SPEC.loader.exec_module(sync)


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _entry(source_id: str, content_sha256: str, *, status: str = "active") -> dict:
    return {"source": {"source_id": source_id, "status": status, "content_sha256": content_sha256}}


def _real_entry(source_id: str, raw_sha256: str, *, extracted: str, status: str = "active") -> dict:
    """The shape the catalog actually publishes: raw hash under metadata, derived under source."""

    return {
        "source": {
            "source_id": source_id,
            "status": status,
            "content_sha256": extracted,
            "uri": f"cas://raw/sha256/{raw_sha256}",
            "metadata": {"original_object_sha256": raw_sha256},
        }
    }


def test_a_file_already_in_the_library_is_skipped(tmp_path: Path) -> None:
    path = _write(tmp_path / "knowledge" / "default-credentials.md", "generic material\n")
    digest = sync.hashlib.sha256(path.read_bytes()).hexdigest()

    # The catalog publishes the *derived* markdown hash beside the raw one: the sync has to
    # match the raw hash, or every deploy re-ingests the same file.  Measured 2026-09-19 --
    # the first version matched `content_sha256` and created two duplicate sources.
    plan = sync.plan_sync((path,), (_real_entry("some.other.id", digest, extracted="f" * 64),))

    assert plan[0]["action"] == "skip", plan
    assert plan[0]["why"] == "already in the library (same content)"
    assert _entry("some.other.id", "f" * 64)["source"]["content_sha256"] == "f" * 64


def test_sql_document_with_hand_chosen_id_is_skipped_by_raw_filename_and_hash(tmp_path: Path) -> None:
    path = _write(tmp_path / "knowledge" / "default-credentials.md", "generic material\n")
    digest = sync.hashlib.sha256(path.read_bytes()).hexdigest()
    document = {
        "document_id": "default.credentials.generic",
        "source_id": "default.credentials.generic",
        "title": "Default and weak credentials (generic)",
        "status": "active",
        "metadata": {"owner": "global"},
        "latest": {
            "original_filename": "default-credentials.md",
            "object_sha256": digest,
            "object_uri": f"cas://raw/sha256/{digest}",
        },
    }

    plan = sync.plan_sync((path,), (sync._document_catalog_entry(document),))

    assert plan[0]["action"] == "skip", plan
    assert plan[0]["why"] == "already in the library (same content)"


def test_a_new_file_is_ingested(tmp_path: Path) -> None:
    """Non-vacuous: the sync must actually upload something it has not seen."""

    path = _write(tmp_path / "knowledge" / "new-thing.md", "brand new\n")

    plan = sync.plan_sync((path,), (_entry("cwe.top25.2023", "0" * 64),))

    assert plan[0]["action"] == "new", plan
    assert plan[0]["source_id"] == "new.thing"


def test_changed_content_becomes_a_new_version_of_the_same_id(tmp_path: Path) -> None:
    path = _write(tmp_path / "knowledge" / "new-thing.md", "changed\n")

    plan = sync.plan_sync((path,), (_entry("new.thing", "1" * 64),))

    assert plan[0]["action"] == "version", plan


def test_a_hand_chosen_id_is_kept_instead_of_minting_a_second_source(tmp_path: Path) -> None:
    """The library's ids were chosen by hand; the file name is what identifies the document.

    Measured 2026-09-19: `cwe-top25.md` had been uploaded as `cwe.top25.2023`, so the
    derived id (`cwe.top25`) did not exist and the first version of this sync created a
    *second* source for a document that was already there.
    """

    path = _write(tmp_path / "knowledge" / "cwe-top25.md", "current revision\n")
    catalog = (
        {
            "source": {
                "source_id": "cwe.top25.2023",
                "status": "active",
                "content_sha256": "a" * 64,
                "metadata": {
                    "original_filename": "cwe-top25.md",
                    "original_object_sha256": "b" * 64,
                },
            }
        },
    )

    plan = sync.plan_sync((path,), catalog)

    assert plan[0]["action"] == "version", plan
    assert plan[0]["source_id"] == "cwe.top25.2023", plan


def test_frontmatter_controls_upload_identity_and_readable_metadata(tmp_path: Path) -> None:
    path = _write(
        tmp_path / "knowledge" / "cwe-top25.md",
        "---\n"
        "source_id: cwe.top25.2023\n"
        "title: CWE Top 25 (2023)\n"
        "summary: Curated weakness testing guidance.\n"
        "tags: [cwe, top25, testing]\n"
        "---\n"
        "# CWE Top 25\n\nTesting guidance.\n",
    )

    plan = sync.plan_sync((path,), ())
    metadata = sync.document_metadata(path)

    assert plan[0]["action"] == "new", plan
    assert plan[0]["source_id"] == "cwe.top25.2023", plan
    assert metadata["title"] == "CWE Top 25 (2023)"
    assert metadata["summary"] == "Curated weakness testing guidance."
    assert metadata["tags"] == "cwe,top25,testing", metadata


def test_direct_repository_source_is_not_uploaded_as_a_duplicate(tmp_path: Path) -> None:
    path = _write(
        tmp_path / "knowledge" / "cwe-top25.md",
        "---\nsource_id: cwe.top25.2023\ntitle: CWE Top 25 (2023)\n---\n# CWE\n",
    )
    catalog = (
        {
            "source": {
                "source_id": "cwe.top25.2023",
                "status": "active",
                "path": str(path.resolve()),
                "content_sha256": "f" * 64,
            }
        },
    )

    plan = sync.plan_sync((path,), catalog)

    assert plan[0]["action"] == "skip", plan


def test_frontmatter_less_markdown_gets_a_human_title_and_summary(tmp_path: Path) -> None:
    path = _write(
        tmp_path / "knowledge" / "default-credentials.md",
        "# Default and weak credentials\n\n"
        "Generic, target-neutral material for authorised testing.\n",
    )

    metadata = sync.document_metadata(path)

    assert metadata["title"] == "Default and weak credentials", metadata
    assert metadata["summary"] == "Generic, target-neutral material for authorised testing.", metadata


def test_a_file_under_an_excluded_directory_is_not_a_source(tmp_path: Path) -> None:
    _write(tmp_path / "knowledge" / "objects" / "derived" / "copy.md", "archive copy\n")
    kept = _write(tmp_path / "knowledge" / "cwe-top25.md", "weaknesses\n")

    files = sync.repo_knowledge_files(tmp_path)

    assert files == (kept,), files


def test_the_repository_itself_offers_its_sources() -> None:
    """The deploy reads the real tree, so the real tree has to have something to ingest."""

    files = sync.repo_knowledge_files(ROOT)
    names = {path.name for path in files}
    assert "cwe-top25.md" in names
    assert "default-credentials.md" in names


def test_sync_uses_no_authorization_when_authentication_is_disabled(monkeypatch) -> None:
    monkeypatch.setattr(
        sync,
        "_request_json",
        lambda *_args, **_kwargs: {"auth_enabled": False},
    )

    assert sync._resolve_authorization([], environ={}) == ("", "")


def test_sync_defers_cleanly_when_authentication_enabled_without_credentials(
    monkeypatch,
) -> None:
    monkeypatch.setattr(
        sync,
        "_request_json",
        lambda *_args, **_kwargs: {"auth_enabled": True},
    )

    authorization, notice = sync._resolve_authorization([], environ={})

    assert authorization == ""
    assert "NETSEC_ADMIN_PASSWORD" in notice
    assert "NETSEC_AUTH_TOKEN" in notice


def test_sync_token_takes_precedence_without_password_login(monkeypatch) -> None:
    monkeypatch.setattr(
        sync,
        "_request_json",
        lambda *_args, **_kwargs: {"auth_enabled": True},
    )

    def _unexpected_login(_username: str, _password: str) -> str:
        raise AssertionError("password login must not run when a token is supplied")

    monkeypatch.setattr(sync, "_login_admin", _unexpected_login)

    assert sync._resolve_authorization(
        [],
        environ={"NETSEC_AUTH_TOKEN": "session-token"},
    ) == ("Bearer session-token", "")


def test_sync_password_logs_in_and_uses_bearer_session(monkeypatch) -> None:
    monkeypatch.setattr(
        sync,
        "_request_json",
        lambda *_args, **_kwargs: {"auth_enabled": True},
    )
    calls: list[tuple[str, str]] = []

    def _login(username: str, password: str) -> str:
        calls.append((username, password))
        return "fresh-session"

    monkeypatch.setattr(sync, "_login_admin", _login)

    assert sync._resolve_authorization(
        ["--password-env", "CUSTOM_ADMIN_PASSWORD"],
        environ={"CUSTOM_ADMIN_PASSWORD": "temporary-admin-password"},
    ) == ("Bearer fresh-session", "")
    assert calls == [("admin", "temporary-admin-password")]


def test_sync_extracts_only_the_admin_session_cookie() -> None:
    assert (
        sync._session_token_from_set_cookie(
            "netsec_session=opaque-token; Path=/; HttpOnly; SameSite=lax; Max-Age=604800"
        )
        == "opaque-token"
    )


def test_catalog_requests_forward_the_authorization_header(monkeypatch) -> None:
    seen: list[str] = []

    def _request(url: str, *, authorization: str = "", **_kwargs):
        seen.append(authorization)
        if "/knowledge/catalog" in url:
            return {"entries": []}
        return {"documents": []}

    monkeypatch.setattr(sync, "_request_json", _request)

    assert sync._catalog(authorization="Bearer opaque-token") == []
    assert seen == ["Bearer opaque-token", "Bearer opaque-token"]
