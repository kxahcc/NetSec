from __future__ import annotations

import hashlib
import json
import logging
import mimetypes
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import httpx

from .ingestion import KnowledgeDocumentIngestionService, KnowledgeDocumentUpload
from .models import (
    KnowledgeDocumentStatusUpdateRequest,
    KnowledgeSourceType,
    KnowledgeTrustLevel,
)


logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class KnowledgeConditionalFetchResult:
    status: Literal["modified", "not_modified"]
    data: bytes
    content_type: str
    final_url: str
    etag: str = ""
    last_modified: str = ""


@dataclass(frozen=True, slots=True)
class KnowledgeRefreshSummary:
    checked_count: int = 0
    updated_count: int = 0
    not_modified_count: int = 0
    failed_count: int = 0
    directory_ingested_count: int = 0
    directory_disabled_count: int = 0
    recovered_job_count: int = 0


class KnowledgeConditionalHttpFetcher:
    """Bounded conditional HTTP fetcher used by durable URL refresh jobs."""

    def __init__(self, *, max_bytes: int = 20 * 1024 * 1024) -> None:
        self.max_bytes = max(1, int(max_bytes))

    def fetch(
        self,
        url: str,
        *,
        etag: str = "",
        last_modified: str = "",
        timeout_seconds: float = 20.0,
    ) -> KnowledgeConditionalFetchResult:
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("knowledge URL must be an absolute HTTP or HTTPS URL")
        headers = {
            "Accept": "text/html,application/xhtml+xml,application/pdf,text/plain,application/json,*/*;q=0.5",
            "User-Agent": "NetSec-Agent-V3-Knowledge-Refresh/1.0",
        }
        if etag:
            headers["If-None-Match"] = etag
        if last_modified:
            headers["If-Modified-Since"] = last_modified
        with httpx.Client(
            follow_redirects=True,
            timeout=httpx.Timeout(timeout_seconds),
            headers=headers,
        ) as client:
            with client.stream("GET", url) as response:
                if response.status_code == 304:
                    return KnowledgeConditionalFetchResult(
                        status="not_modified",
                        data=b"",
                        content_type="",
                        final_url=str(response.url),
                        etag=response.headers.get("etag", etag),
                        last_modified=response.headers.get("last-modified", last_modified),
                    )
                response.raise_for_status()
                chunks: list[bytes] = []
                byte_count = 0
                for chunk in response.iter_bytes():
                    byte_count += len(chunk)
                    if byte_count > self.max_bytes:
                        raise ValueError("knowledge URL response exceeds the configured ingestion limit")
                    chunks.append(chunk)
                return KnowledgeConditionalFetchResult(
                    status="modified",
                    data=b"".join(chunks),
                    content_type=response.headers.get("content-type", "application/octet-stream").split(";", 1)[0].strip(),
                    final_url=str(response.url),
                    etag=response.headers.get("etag", ""),
                    last_modified=response.headers.get("last-modified", ""),
                )


class KnowledgeRefreshService:
    """Refresh URL and local-directory sources through the canonical ingestion pipeline."""

    def __init__(
        self,
        ingestion: KnowledgeDocumentIngestionService,
        *,
        fetcher: KnowledgeConditionalHttpFetcher | None = None,
        local_root: str | Path | None = None,
        manifest_path: str | Path | None = None,
        stable_file_age_seconds: float = 2.0,
    ) -> None:
        self.ingestion = ingestion
        self.fetcher = fetcher or KnowledgeConditionalHttpFetcher()
        self.local_root = Path(local_root).resolve() if local_root else None
        self.manifest_path = Path(manifest_path) if manifest_path else None
        self.stable_file_age_seconds = max(0.0, float(stable_file_age_seconds))

    def refresh_due_urls(self, *, now: datetime | None = None, limit: int = 20) -> KnowledgeRefreshSummary:
        now = now or _utc_now()
        checked = updated = not_modified = failed = 0
        for document in self.ingestion.list_documents().documents:
            if checked >= max(1, int(limit)):
                break
            if document.source_type is not KnowledgeSourceType.WEB or document.status.value == "disabled":
                continue
            if bool(document.metadata.get("refresh_paused", False)):
                continue
            if not _refresh_due(document.metadata, now=now):
                continue
            checked += 1
            try:
                outcome = self.refresh_url_document(document.document_id, now=now)
                if outcome == "not_modified":
                    not_modified += 1
                else:
                    updated += 1
            except Exception as exc:  # noqa: BLE001 - persisted backoff keeps the daemon healthy.
                failed += 1
                attempts = int(document.metadata.get("refresh_failure_count") or 0) + 1
                delay_seconds = _refresh_backoff_seconds(document.document_id, attempts)
                circuit_open = attempts >= 5
                if circuit_open:
                    delay_seconds = max(delay_seconds, 6 * 3600)
                self.ingestion.document_store.touch_document_metadata(
                    document.document_id,
                    actor_id="knowledge_refresh_daemon",
                    metadata={
                        "refresh_failure_count": attempts,
                        "last_refresh_error_type": type(exc).__name__,
                        "last_refresh_error": str(exc)[:500],
                        "refresh_circuit_open": circuit_open,
                        "refresh_state": "stale" if document.active_version else "failed",
                        "next_refresh_at": (now + timedelta(seconds=delay_seconds)).isoformat(),
                    },
                    event_type="knowledge.document.refresh_failed",
                )
        return KnowledgeRefreshSummary(
            checked_count=checked,
            updated_count=updated,
            not_modified_count=not_modified,
            failed_count=failed,
        )

    def refresh_url_document(self, document_id: str, *, now: datetime | None = None) -> Literal["updated", "not_modified"]:
        now = now or _utc_now()
        document = self.ingestion.detail(document_id).document
        url = str(document.metadata.get("source_uri") or "").strip()
        if not url:
            raise ValueError(f"knowledge document {document_id} has no source_uri")
        result = self.fetcher.fetch(
            url,
            etag=str(document.metadata.get("etag") or ""),
            last_modified=str(document.metadata.get("last_modified") or ""),
        )
        ttl_seconds = max(300, int(document.metadata.get("ttl_seconds") or 604800))
        refresh_metadata = {
            "source_uri": result.final_url or url,
            "retrieved_at": now.isoformat(),
            "ttl_seconds": ttl_seconds,
            "etag": result.etag,
            "last_modified": result.last_modified,
            "refresh_failure_count": 0,
            "last_refresh_error_type": "",
            "last_refresh_error": "",
            "refresh_circuit_open": False,
            "refresh_state": "fresh",
            "next_refresh_at": (now + timedelta(seconds=ttl_seconds)).isoformat(),
            "stale_while_revalidate_seconds": max(3600, min(ttl_seconds, 86400)),
        }
        if result.status == "not_modified":
            self.ingestion.document_store.touch_document_metadata(
                document_id,
                actor_id="knowledge_refresh_daemon",
                metadata=refresh_metadata,
                event_type="knowledge.document.refresh_not_modified",
            )
            self.ingestion.catalog_store.touch_source_freshness(
                document.source_id,
                retrieved_at=now,
                metadata=refresh_metadata,
            )
            return "not_modified"
        parsed_url = urlparse(result.final_url)
        filename = Path(parsed_url.path).name or "web-knowledge.html"
        if "." not in filename and "html" in result.content_type:
            filename += ".html"
        existing_owner = "global"
        try:
            existing_source, _chunks = self.ingestion.catalog_store.find_source(document.source_id)
            existing_owner = existing_source.owner
        except Exception:
            existing_owner = "global"
        mutation = self.ingestion.ingest(
            KnowledgeDocumentUpload(
                data=result.data,
                filename=filename,
                content_type=result.content_type,
                actor_id="knowledge_refresh_daemon",
                owner=existing_owner,
                document_id=document.document_id,
                source_id=document.source_id,
                title=document.title,
                tags=document.tags,
                source_type=KnowledgeSourceType.WEB,
                trust_level=KnowledgeTrustLevel.NETWORK_UNTRUSTED,
                uri=result.final_url,
                retrieved_at=now,
                ttl_seconds=ttl_seconds,
                metadata=refresh_metadata,
            )
        )
        if mutation.job.status.value == "failed":
            raise RuntimeError(mutation.job.error_message or "knowledge URL refresh ingestion failed")
        return "updated"

    def scan_local_directory(self, *, now: datetime | None = None) -> KnowledgeRefreshSummary:
        if self.local_root is None or self.manifest_path is None:
            return KnowledgeRefreshSummary()
        now = now or _utc_now()
        self.local_root.mkdir(parents=True, exist_ok=True)
        previous = _load_manifest(self.manifest_path)
        current: dict[str, dict[str, Any]] = {}
        ingested = disabled = failed = 0
        for path in sorted(self.local_root.rglob("*")):
            if not path.is_file() or path.suffix.lower() not in {".md", ".txt", ".html", ".htm", ".pdf", ".docx"}:
                continue
            stat = path.stat()
            if now.timestamp() - stat.st_mtime < self.stable_file_age_seconds:
                continue
            relative = path.relative_to(self.local_root).as_posix()
            data = path.read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            document_id = _local_document_id(relative)
            current[relative] = {
                "sha256": digest,
                "document_id": document_id,
                "size": len(data),
                "mtime_ns": stat.st_mtime_ns,
            }
            if previous.get(relative, {}).get("sha256") == digest:
                continue
            try:
                mutation = self.ingestion.ingest(
                    KnowledgeDocumentUpload(
                        data=data,
                        filename=path.name,
                        content_type=mimetypes.guess_type(path.name)[0] or "application/octet-stream",
                        actor_id="knowledge_directory_watcher",
                        document_id=document_id,
                        source_id=document_id,
                        title=path.stem,
                        source_type=KnowledgeSourceType.IMPORTED_FILE,
                        trust_level=KnowledgeTrustLevel.OPERATOR_REVIEWED,
                        metadata={"upload_channel": "local_directory", "local_relative_path": relative},
                    )
                )
                if mutation.job.status.value == "failed":
                    raise RuntimeError(mutation.job.error_message or "local knowledge ingestion failed")
                ingested += 1
            except Exception:
                failed += 1
        for relative, row in previous.items():
            if relative in current:
                continue
            try:
                self.ingestion.set_status(
                    str(row.get("document_id") or _local_document_id(relative)),
                    KnowledgeDocumentStatusUpdateRequest(
                        actor_id="knowledge_directory_watcher",
                        status="disabled",
                        reason="Local source was removed; retained as a tombstoned historical document.",
                    ),
                )
                disabled += 1
            except FileNotFoundError:
                continue
        _write_manifest(self.manifest_path, current)
        return KnowledgeRefreshSummary(
            failed_count=failed,
            directory_ingested_count=ingested,
            directory_disabled_count=disabled,
        )


class KnowledgeMaintenanceDaemon:
    """Small background coordinator; durable state remains in SQL and the manifest."""

    def __init__(
        self,
        service: KnowledgeRefreshService,
        *,
        interval_seconds: float = 60.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.service = service
        self.interval_seconds = max(5.0, float(interval_seconds))
        self._clock = clock or time.monotonic
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._wake.clear()
        self._thread = threading.Thread(target=self._run, name="knowledge-maintenance", daemon=True)
        self._thread.start()

    def wake(self) -> None:
        """Notify the daemon that durable ingestion work is ready."""

        self._wake.set()

    def stop(self, *, timeout: float = 10.0) -> None:
        self._stop.set()
        self._wake.set()
        if self._thread is not None:
            self._thread.join(timeout=max(0.0, timeout))

    def run_once(self) -> KnowledgeRefreshSummary:
        recovered = self.service.ingestion.recover_pending_jobs()
        url_summary = self.service.refresh_due_urls()
        directory_summary = self.service.scan_local_directory()
        return KnowledgeRefreshSummary(
            checked_count=url_summary.checked_count,
            updated_count=url_summary.updated_count,
            not_modified_count=url_summary.not_modified_count,
            failed_count=url_summary.failed_count + directory_summary.failed_count,
            directory_ingested_count=directory_summary.directory_ingested_count,
            directory_disabled_count=directory_summary.directory_disabled_count,
            recovered_job_count=len(recovered),
        )

    def _run(self) -> None:
        # Durable ingestion jobs are the priority lane: poll them on a short
        # cadence so a slow URL/directory refresh cycle can never starve a
        # queued reprocess/retry.  The full refresh still runs at most once
        # per interval, which keeps upstream polling bounded for environments
        # with slow or unreachable sources.
        quick_interval = max(5.0, min(10.0, self.interval_seconds / 6.0))
        last_full_refresh = 0.0
        while not self._stop.is_set():
            try:
                recovered = self.service.ingestion.recover_pending_jobs()
                if recovered:
                    logger.info(
                        "knowledge maintenance recovered %d queued/running job(s)",
                        len(recovered),
                    )
            except Exception:
                logger.exception("knowledge maintenance job recovery failed")
            now = self._clock()
            if now - last_full_refresh >= self.interval_seconds:
                last_full_refresh = now
                try:
                    self.service.refresh_due_urls()
                    self.service.scan_local_directory()
                except Exception:
                    logger.exception("knowledge maintenance refresh cycle failed")
            self._wake.wait(quick_interval)
            self._wake.clear()


def _refresh_due(metadata: dict[str, Any], *, now: datetime) -> bool:
    next_refresh = _parse_datetime(metadata.get("next_refresh_at"))
    if next_refresh is not None:
        return now >= next_refresh
    retrieved = _parse_datetime(metadata.get("retrieved_at"))
    ttl_seconds = int(metadata.get("ttl_seconds") or 604800)
    return retrieved is None or now >= retrieved + timedelta(seconds=max(300, ttl_seconds))


def _refresh_backoff_seconds(document_id: str, attempts: int) -> int:
    """Deterministic jitter keeps tests reproducible while preventing synchronized retries."""

    base = min(86400, 60 * (2 ** min(max(0, attempts - 1), 10)))
    seed = hashlib.sha256(f"{document_id}:{attempts}".encode("utf-8")).digest()[0]
    jitter = 0.85 + (seed / 255.0) * 0.30
    return max(60, min(86400, int(round(base * jitter))))


def _parse_datetime(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str) and value:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    return None


def _local_document_id(relative_path: str) -> str:
    slug = "".join(char.lower() if char.isalnum() or char in "._-" else "-" for char in relative_path)
    slug = "-".join(part for part in slug.split("-") if part).strip("-._")[:120]
    digest = hashlib.sha256(relative_path.encode("utf-8")).hexdigest()[:12]
    return f"local-{slug or 'knowledge'}-{digest}"[:160]


def _load_manifest(path: Path) -> dict[str, dict[str, Any]]:
    if not path.exists():
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError):
        return {}
    files = payload.get("files") if isinstance(payload, dict) else None
    return {str(key): dict(value) for key, value in files.items() if isinstance(value, dict)} if isinstance(files, dict) else {}


def _write_manifest(path: Path, files: dict[str, dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(
            {
                "schema_version": "netsec.knowledge_directory_manifest/1",
                "updated_at": _utc_now().isoformat(),
                "files": files,
            },
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    temporary.replace(path)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)
