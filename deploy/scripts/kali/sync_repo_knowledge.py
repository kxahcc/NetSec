#!/usr/bin/env python3
"""Make the repository's built-in knowledge actually reachable by a run.

Why this exists (C.80h, measured 2026-09-19): a Markdown file under ``knowledge/`` is
version-controlled, but nothing ingested it.  ``POST /knowledge:reindex`` left
``source_count`` at 57 while the repository held three sources; only after the same file was
uploaded by hand did the catalog list 58.  A run's ``consult(kind=knowledge)`` can only see
what the catalog holds, so a file that is never ingested is an inert artifact -- the same
shape as the other "implemented but unreachable" defects this round.

Idempotent by content: a file whose sha256 already matches an active source is skipped, so
running this on every deploy is cheap and cannot create duplicates.  A file whose derived
source id exists with *different* content is uploaded as a new version -- the same rule the
operator's own uploads follow.

Usage (control-plane host, from the repository root, server already up)::

    python deploy/scripts/kali/sync_repo_knowledge.py [--dry-run]
"""

from __future__ import annotations

import hashlib
import json
import mimetypes
import sys
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

BASE = "http://127.0.0.1:8000"

#: Directories under ``knowledge/`` that hold archives, object storage and staging copies
#: rather than current sources -- the same set the registry walk excludes, kept here so a
#: new file cannot be ingested from one and skipped by the other.
EXCLUDED_PARTS = frozenset({"versions", "objects", "import-sources", "inbox", ".runtime"})


def repo_knowledge_files(root: Path) -> tuple[Path, ...]:
    """The Markdown sources the repository offers as built-in knowledge."""

    base = root / "knowledge"
    if not base.is_dir():
        return ()
    found = [
        path
        for path in sorted(base.rglob("*.md"))
        if not EXCLUDED_PARTS.intersection(path.relative_to(base).parts)
    ]
    return tuple(found)


def source_id_for(path: Path) -> str:
    """A stable id for a repository file: its stem, dot-separated.

    Derivation only has to be deterministic; the *content* hash is what makes the sync
    idempotent, so a source that was previously uploaded under a hand-chosen id is still
    recognised and never duplicated.
    """

    stem = path.stem.strip().lower()
    return ".".join(part for part in stem.replace("-", ".").replace("_", ".").split(".") if part)


def plan_sync(
    files: Iterable[Path],
    catalog: Sequence[Mapping[str, Any]],
) -> tuple[dict[str, Any], ...]:
    """What to upload and what is already there, one row per file.

    ``skip`` when an active source already carries this exact content, whatever its id;
    ``version`` when the derived id exists with different content (so the same source is
    updated rather than duplicated); ``new`` otherwise.
    """

    by_id: dict[str, Mapping[str, Any]] = {}
    by_filename: dict[str, Mapping[str, Any]] = {}
    shas: set[str] = set()
    for entry in catalog:
        source = entry.get("source") if isinstance(entry, Mapping) else None
        source = source if isinstance(source, Mapping) else {}
        if str(source.get("status") or "") != "active":
            continue
        source_id = str(source.get("source_id") or "")
        if source_id:
            by_id[source_id] = source
        filename = _original_filename(source)
        if filename:
            by_filename.setdefault(filename, source)
        # The file's own hash, not the extracted markdown's.  ``content_sha256`` is the
        # hash of the *derived* markdown (the parser's output), so comparing a repository
        # file against it never matches -- measured 2026-09-19: the first version of this
        # sync re-ingested all three sources as duplicates because of exactly that.
        for digest in _raw_digests(source):
            shas.add(digest)

    rows: list[dict[str, Any]] = []
    for path in files:
        data = path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        source_id = source_id_for(path)
        incumbent = by_filename.get(path.name)
        if digest in shas:
            action, why = "skip", "already in the library (same content)"
        elif incumbent is not None:
            # The library already holds *this file*, under whatever id it was first
            # uploaded with (ids were hand-chosen: `cwe.top25.2023`, `default.credentials
            # .generic`).  Keying on the file name keeps that id and updates it, instead
            # of minting a second source for the same document -- measured 2026-09-19:
            # the first version derived `cwe.top25` and duplicated a source that was
            # already there.
            source_id = str(incumbent.get("source_id") or source_id)
            action, why = "version", "the library holds this file; this is newer content"
        elif source_id in by_id:
            action, why = "version", "the id exists; this is newer content"
        else:
            action, why = "new", "not in the library"
        rows.append(
            {
                "path": path,
                "source_id": source_id,
                "sha256": digest,
                "bytes": len(data),
                "action": action,
                "why": why,
            }
        )
    return tuple(rows)


def _original_filename(source: Mapping[str, Any]) -> str:
    metadata = source.get("metadata")
    if not isinstance(metadata, Mapping):
        return ""
    return str(metadata.get("original_filename") or "").strip()


def _raw_digests(source: Mapping[str, Any]) -> tuple[str, ...]:
    """Every hash this entry records for the *original* object."""

    found: list[str] = []
    metadata = source.get("metadata")
    if isinstance(metadata, Mapping):
        for key in ("original_object_sha256", "sha256", "source_sha256"):
            digest = str(metadata.get(key) or "")
            if digest:
                found.append(digest)
    uri = str(source.get("uri") or "")
    marker = "cas://raw/sha256/"
    if uri.startswith(marker):
        found.append(uri[len(marker) :])
    return tuple(dict.fromkeys(found))


def _multipart(fields: Mapping[str, str], file_field: str, filename: str, data: bytes) -> tuple[bytes, str]:
    boundary = "----netsecknowledge" + uuid.uuid4().hex
    body = bytearray()
    for name, value in fields.items():
        body += f"--{boundary}\r\n".encode()
        body += f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode()
        body += f"{value}\r\n".encode()
    content_type = mimetypes.guess_type(filename)[0] or "text/markdown"
    body += f"--{boundary}\r\n".encode()
    body += (
        f'Content-Disposition: form-data; name="{file_field}"; filename="{filename}"\r\n'
        f"Content-Type: {content_type}\r\n\r\n"
    ).encode()
    body += data
    body += f"\r\n--{boundary}--\r\n".encode()
    return bytes(body), f"multipart/form-data; boundary={boundary}"


def _post_multipart(url: str, fields: Mapping[str, str], path: Path, data: bytes) -> dict[str, Any]:
    body, content_type = _multipart(fields, "file", path.name, data)
    request = urllib.request.Request(url, data=body, method="POST")  # noqa: S310 - local control plane
    request.add_header("Content-Type", content_type)
    with urllib.request.urlopen(request, timeout=120) as response:  # noqa: S310
        return json.load(response)


def _catalog() -> list[dict[str, Any]]:
    with urllib.request.urlopen(f"{BASE}/knowledge/catalog", timeout=120) as response:  # noqa: S310
        payload = json.load(response)
    return list(payload.get("entries") or ())


def main(argv: Sequence[str]) -> int:
    dry_run = "--dry-run" in argv
    root = Path.cwd()
    files = repo_knowledge_files(root)
    if not files:
        print("knowledge sync: no repository sources found under knowledge/")
        return 0
    try:
        catalog = _catalog()
    except Exception as exc:  # noqa: BLE001 - the deploy must say why it could not sync
        print(f"knowledge sync: catalog unreadable ({type(exc).__name__}: {exc})")
        return 1

    plan = plan_sync(files, catalog)
    uploaded = 0
    for row in plan:
        if row["action"] == "skip":
            print(f"  skip   {row['path'].name}  ({row['why']})")
            continue
        if dry_run:
            print(f"  would-{row['action']} {row['path'].name}  ({row['why']})")
            continue
        data = row["path"].read_bytes()
        try:
            _post_multipart(
                f"{BASE}/knowledge/documents:upload",
                {
                    "source_id": row["source_id"],
                    "title": row["path"].stem.replace("-", " ").strip().capitalize(),
                    "summary": "Repository knowledge source, ingested at deploy time.",
                    "tags": "builtin,repository",
                    "source_type": "builtin",
                    "trust_level": "builtin_reviewed",
                    "actor_id": "deploy",
                },
                row["path"],
                data,
            )
        except Exception as exc:  # noqa: BLE001 - one file must not stop the others
            print(f"  failed {row['path'].name}  ({type(exc).__name__}: {exc})")
            continue
        uploaded += 1
        print(f"  {row['action']:<7} {row['path'].name}  -> {row['source_id']}")

    print(
        f"knowledge sync: {len(plan)} repository source(s), {uploaded} ingested, "
        f"{sum(1 for row in plan if row['action'] == 'skip')} already present"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
