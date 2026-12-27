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
import os
import re
import sys
import urllib.request
import uuid
from http.cookies import SimpleCookie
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


def _clean_scalar(value: str) -> str:
    cleaned = value.strip()
    if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in {"'", '"'}:
        cleaned = cleaned[1:-1]
    if cleaned.startswith("[") and cleaned.endswith("]"):
        items = [item.strip().strip("'\"") for item in cleaned[1:-1].split(",")]
        cleaned = ",".join(item for item in items if item)
    return cleaned


def parse_frontmatter(text: str) -> tuple[dict[str, str], str]:
    """Parse the flat YAML metadata used by repository knowledge sources."""

    lines = text.splitlines(keepends=True)
    if not lines or lines[0].strip() != "---":
        return {}, text
    closing = next(
        (index for index in range(1, len(lines)) if lines[index].strip() in {"---", "..."}),
        None,
    )
    if closing is None:
        return {}, text
    metadata: dict[str, str] = {}
    for line in lines[1:closing]:
        if not line.strip() or line[:1].isspace() or line.lstrip().startswith("#"):
            continue
        if ":" not in line:
            continue
        key, raw_value = line.split(":", 1)
        value = _clean_scalar(raw_value)
        if key.strip() and value:
            metadata[key.strip().lower()] = value
    return metadata, "".join(lines[closing + 1 :])


def _fallback_title(body: str, path: Path) -> str:
    for line in body.splitlines():
        stripped = line.strip()
        if stripped.startswith("#") and stripped.lstrip("#").strip():
            return stripped.lstrip("#").strip()
    return path.stem.replace("-", " ").replace("_", " ").strip().capitalize()


def _fallback_summary(body: str) -> str:
    for line in body.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "```", "---", "- ", "* ", ">")):
            continue
        summary = re.sub(r"[*_`]+", "", stripped).strip()
        if summary:
            return summary[:320]
    return "Repository knowledge source, ingested at deploy time."


def document_metadata(path: Path) -> dict[str, str]:
    text = path.read_text(encoding="utf-8", errors="replace")
    frontmatter, body = parse_frontmatter(text)
    return {
        "source_id": frontmatter.get("source_id") or source_id_for(path),
        "title": frontmatter.get("title") or _fallback_title(body, path),
        "summary": frontmatter.get("summary") or _fallback_summary(body),
        "tags": frontmatter.get("tags") or "builtin,repository",
        "source_type": frontmatter.get("source_type") or "builtin",
        "trust_level": frontmatter.get("trust_level") or "builtin_reviewed",
    }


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
    direct_paths: set[str] = set()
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
        source_path = str(source.get("path") or "").strip()
        if source_path:
            try:
                direct_paths.add(str(Path(source_path).resolve()))
            except OSError:
                pass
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
        metadata = document_metadata(path)
        source_id = metadata["source_id"]
        incumbent = by_filename.get(path.name)
        try:
            resolved = str(path.resolve())
        except OSError:
            resolved = str(path)
        if digest in shas or resolved in direct_paths:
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


def _request_json(
    url: str,
    *,
    authorization: str = "",
    method: str = "GET",
    payload: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    headers: dict[str, str] = {}
    data: bytes | None = None
    if authorization:
        headers["Authorization"] = authorization
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(  # noqa: S310 - local control plane
        url,
        data=data,
        headers=headers,
        method=method,
    )
    with urllib.request.urlopen(request, timeout=120) as response:  # noqa: S310
        return json.load(response)


def _session_token_from_set_cookie(value: str) -> str:
    cookie = SimpleCookie()
    cookie.load(str(value or ""))
    morsel = cookie.get("netsec_session")
    if morsel is None or not morsel.value:
        raise RuntimeError("admin login did not return a session cookie")
    return str(morsel.value)


def _login_admin(username: str, password: str) -> str:
    request = urllib.request.Request(  # noqa: S310 - local control plane
        f"{BASE}/auth/login",
        data=json.dumps({"username": username, "password": password}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=120) as response:  # noqa: S310
        json.load(response)
        return _session_token_from_set_cookie(response.headers.get("Set-Cookie", ""))


def _option_value(argv: Sequence[str], option: str, default: str) -> str:
    prefix = f"{option}="
    for index, token in enumerate(argv):
        if token == option and index + 1 < len(argv):
            return str(argv[index + 1])
        if token.startswith(prefix):
            return token[len(prefix) :]
    return default


def _resolve_authorization(
    argv: Sequence[str],
    *,
    environ: Mapping[str, str] | None = None,
) -> tuple[str, str]:
    status = _request_json(f"{BASE}/auth/status")
    if not status.get("auth_enabled"):
        return "", ""
    values = os.environ if environ is None else environ
    token_env = _option_value(argv, "--token-env", "NETSEC_AUTH_TOKEN")
    token = str(values.get(token_env) or "").strip()
    if token:
        return f"Bearer {token}", ""
    password_env = _option_value(argv, "--password-env", "NETSEC_ADMIN_PASSWORD")
    password = str(values.get(password_env) or "")
    if password:
        username = _option_value(argv, "--username", "admin")
        return f"Bearer {_login_admin(username, password)}", ""
    return "", (
        "authentication is enabled; set NETSEC_ADMIN_PASSWORD or NETSEC_AUTH_TOKEN "
        "for a one-shot repository knowledge sync"
    )


def _post_multipart(
    url: str,
    fields: Mapping[str, str],
    path: Path,
    data: bytes,
    *,
    authorization: str = "",
) -> dict[str, Any]:
    body, content_type = _multipart(fields, "file", path.name, data)
    request = urllib.request.Request(url, data=body, method="POST")  # noqa: S310 - local control plane
    request.add_header("Content-Type", content_type)
    if authorization:
        request.add_header("Authorization", authorization)
    with urllib.request.urlopen(request, timeout=120) as response:  # noqa: S310
        return json.load(response)


def _catalog(*, authorization: str = "") -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    payload = _request_json(
        f"{BASE}/knowledge/catalog",
        authorization=authorization,
    )
    entries.extend(payload.get("entries") or ())
    # The catalog is not the only authority for ingested document identity:
    # hand-chosen IDs and SQL-backed document versions live under
    # /knowledge/documents.  Planning only against /knowledge/catalog made a
    # deploy upload the same raw file again whenever its existing source used
    # a different source_id.
    offset = 0
    limit = 200
    while offset < 10000:
        documents_payload = _request_json(
            f"{BASE}/knowledge/documents?limit={limit}&offset={offset}",
            authorization=authorization,
        )
        documents = list(documents_payload.get("documents") or ())
        entries.extend(
            _document_catalog_entry(document)
            for document in documents
            if isinstance(document, Mapping)
        )
        if len(documents) < limit:
            break
        offset += limit
    return entries


def _document_catalog_entry(document: Mapping[str, Any]) -> dict[str, Any]:
    """Project one SQL document record into the catalog source shape."""

    latest = document.get("latest")
    latest = latest if isinstance(latest, Mapping) else {}
    metadata = document.get("metadata")
    metadata = dict(metadata) if isinstance(metadata, Mapping) else {}
    original_filename = str(
        latest.get("original_filename")
        or metadata.get("original_filename")
        or ""
    ).strip()
    if original_filename:
        metadata["original_filename"] = original_filename
    digest = str(
        latest.get("object_sha256")
        or latest.get("raw_sha256")
        or ""
    ).strip()
    uri = str(latest.get("object_uri") or "").strip()
    if not uri and digest:
        uri = f"cas://raw/sha256/{digest}"
    return {
        "source": {
            "source_id": str(
                document.get("source_id")
                or document.get("document_id")
                or ""
            ).strip(),
            "status": str(document.get("status") or latest.get("status") or ""),
            "title": str(document.get("title") or ""),
            "uri": uri,
            "metadata": metadata,
        }
    }


def main(argv: Sequence[str]) -> int:
    dry_run = "--dry-run" in argv
    root = Path.cwd()
    files = repo_knowledge_files(root)
    if not files:
        print("knowledge sync: no repository sources found under knowledge/")
        return 0
    try:
        authorization, notice = _resolve_authorization(argv)
    except Exception as exc:  # noqa: BLE001 - never print credentials
        print(f"knowledge sync: authentication failed ({type(exc).__name__})")
        return 1
    if notice:
        print(f"knowledge sync: skipped ({notice})")
        return 0
    try:
        catalog = _catalog(authorization=authorization)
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
        metadata = document_metadata(row["path"])
        try:
            _post_multipart(
                f"{BASE}/knowledge/documents:upload",
                {
                    "source_id": row["source_id"],
                    "title": metadata["title"],
                    "summary": metadata["summary"],
                    "tags": metadata["tags"],
                    "source_type": metadata["source_type"],
                    "trust_level": metadata["trust_level"],
                    "actor_id": "deploy",
                },
                row["path"],
                data,
                authorization=authorization,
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
