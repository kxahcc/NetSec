"""Fingerprint -> CVE intelligence closed loop.

When a fingerprint identifies a component and version, the platform consults
CVE intelligence (a built-in curated table now; knowledge/MCP adapters can be
hooked later) and records candidates so known-vulnerable versions never slip
through Stage 2.  Lookups are cached per engagement to avoid repeated cost.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
import hashlib


CVE_INTEL_SCHEMA_VERSION = "netsec.cve_intel/1"
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
CACHE_TTL_SECONDS = 24 * 3600
# The curated baseline and learned candidates are external data files
# (configs/ and runtime/state/), resolved from the repository root so the code
# never carries a second embedded copy that can drift from the data.
_PROJECT_ROOT = Path(__file__).resolve().parents[3]
CURATED_TABLE_PATH = _PROJECT_ROOT / "configs" / "shared" / "cve-curated.json"
LEARNED_CVE_PATH = _PROJECT_ROOT / "runtime" / "state" / "cve-learned.json"
_curated_table_cache: tuple[str, tuple[dict[str, Any], ...], float] | None = None


class CveCandidate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    candidate_id: str
    engagement_id: str
    component: str
    version: str
    cve_id: str
    severity: str
    summary: str = Field(default="", max_length=1200)
    source: str = "local_curated"
    confidence: str = "medium"
    matched_fingerprint: str = Field(default="", max_length=1200)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @field_validator("cve_id")
    @classmethod
    def _validate_cve_id(cls, value: str) -> str:
        normalized = str(value or "").strip().upper()
        if not CVE_ID_RE.fullmatch(normalized):
            raise ValueError("cve_id must be a valid CVE identifier")
        return normalized


class CveLookupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    component: str = Field(min_length=1, max_length=200)
    version: str = Field(default="", max_length=200)
    fingerprint_snapshot: dict[str, Any] = Field(default_factory=dict)
    reason: str = Field(default="", max_length=1200)
    #: The classes the caller wants checked for this component (C17).  Intel does not
    #: decide what a CVE means for a target -- the model does -- so the class request is
    #: recorded with the lookup and is what a fingerprint-to-obligation chain keys on.
    expected_classes: tuple[str, ...] = Field(default_factory=tuple, max_length=8)

    @field_validator("fingerprint_snapshot", mode="before")
    @classmethod
    def _coerce_fingerprint_snapshot(cls, value: object) -> dict[str, Any]:
        if isinstance(value, dict):
            return value
        if isinstance(value, (list, tuple)):
            return {"provided": [str(item) for item in value[:20]]}
        if value in (None, ""):
            return {}
        return {"provided": str(value)}


class CveLookupResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = CVE_INTEL_SCHEMA_VERSION
    engagement_id: str
    component: str
    version: str
    candidates: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    count: int = 0
    cached: bool = False
    source: str = "local_curated"
    checked_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class CveIntelStore:
    """Persisted per-engagement CVE lookup cache (JSON, thread-safe)."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path is not None else (_PROJECT_ROOT / "runtime" / "state" / "cve-intel.json")
        self._lock = threading.RLock()

    def lookup(
        self,
        engagement_id: str,
        request: CveLookupRequest,
        *,
        knowledge_lookup: Callable[[str, str], list[dict[str, Any]]] | None = None,
    ) -> CveLookupResponse:
        key = (
            f"{engagement_id}|{request.component.strip().lower()}|"
            f"{request.version.strip()}"
        )
        legacy_key = f"{request.component.strip().lower()}|{request.version.strip()}"
        now = datetime.now(timezone.utc)
        with self._lock:
            document = self._read()
            cached = document.cache.get(key)
            if cached is None:
                # Read the pre-engagement-key cache format once for backward
                # compatibility, but only reuse it when its candidate rows
                # belong to this engagement.
                cached = document.cache.get(legacy_key)
            if cached is not None:
                checked_at = _as_utc(cached.get("checked_at"))
                cached_ids = {str(item) for item in cached.get("candidates", ())}
                # Approved CVE mappings can be added after a cache entry was
                # written.  Do not let a cached response hide a newly
                # approved mapping; evidence patterns are intentionally not
                # considered here because they are not CVEs.
                cached_rows = [
                    row
                    for row in document.candidates
                    if row.engagement_id == engagement_id and row.candidate_id in cached_ids
                ]
                cached_cve_ids = {row.cve_id for row in cached_rows}
                newly_approved_cves = _approved_learned_cve_ids(
                    request.component,
                    request.version,
                ) - cached_cve_ids
                if checked_at is not None and now - checked_at < timedelta(seconds=CACHE_TTL_SECONDS) and not newly_approved_cves:
                    rows = list(document.candidates)
                    rows = [
                        row
                        for row in rows
                        if row.engagement_id == engagement_id and row.candidate_id in cached_ids
                    ]
                    # The cache is keyed by component/version but candidate
                    # records are per-engagement; ids cached under another
                    # engagement (or pruned records) must not return an empty
                    # hit - recompute in that case.
                    if rows:
                        return CveLookupResponse(
                            engagement_id=engagement_id,
                            component=request.component.strip(),
                            version=request.version.strip(),
                            candidates=tuple(row.model_dump(mode="json") for row in rows),
                            count=len(rows),
                            cached=True,
                            source=str(cached.get("source") or "local_curated"),
                            checked_at=checked_at,
                        )
            candidates = lookup_cve_candidates(
                request.component,
                request.version,
                knowledge_lookup=knowledge_lookup,
            )
            records = tuple(
                CveCandidate(
                    candidate_id=f"cve_{uuid4().hex[:16]}",
                    engagement_id=engagement_id,
                    component=request.component.strip(),
                    version=request.version.strip(),
                    cve_id=str(item["cve_id"]),
                    severity=str(item.get("severity") or "unknown"),
                    summary=str(item.get("summary") or "")[:1200],
                    source=str(item.get("source") or "local_curated"),
                    confidence=str(item.get("confidence") or "medium"),
                    matched_fingerprint=json.dumps(request.fingerprint_snapshot, ensure_ascii=False)[:1200],
                )
                for item in candidates
            )
            rows = list(document.candidates)
            rows.extend(records)
            cache = dict(document.cache)
            cache[key] = {
                "checked_at": now.isoformat(),
                "candidates": [record.candidate_id for record in records],
                "source": "local_curated",
            }
            self._write(
                document.model_copy(
                    update={
                        "candidates": tuple(rows[-500:]),
                        "cache": cache,
                    }
                )
            )
        return CveLookupResponse(
            engagement_id=engagement_id,
            component=request.component.strip(),
            version=request.version.strip(),
            candidates=tuple(record.model_dump(mode="json") for record in records),
            count=len(records),
            cached=False,
            source="local_curated",
            checked_at=now,
        )

    def list_candidates(self, engagement_id: str) -> tuple[CveCandidate, ...]:
        return tuple(
            row for row in self._read().candidates if row.engagement_id == engagement_id
        )

    def _read(self) -> Any:
        if not self.path.is_file():
            return _Document(candidates=(), cache={})
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return _Document(candidates=(), cache={})
        try:
            return _Document.model_validate(payload)
        except ValidationError:
            # Older runtime state may contain malformed learning rows.  Keep
            # valid CVE rows and discard only invalid candidates instead of
            # making the entire cache unreadable.
            raw_rows = payload.get("candidates") if isinstance(payload, dict) else ()
            valid_rows: list[CveCandidate] = []
            for raw in raw_rows if isinstance(raw_rows, list) else ():
                try:
                    valid_rows.append(CveCandidate.model_validate(raw))
                except ValidationError:
                    continue
            raw_cache = payload.get("cache") if isinstance(payload, dict) else {}
            return _Document(
                candidates=tuple(valid_rows),
                cache=raw_cache if isinstance(raw_cache, dict) else {},
            )

    def _write(self, document: Any) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(f"{self.path.suffix}.tmp")
        temporary.write_text(
            json.dumps(document.model_dump(mode="json"), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        temporary.replace(self.path)


def _curated_path() -> Path:
    """Curated baseline location, overridable for tests/installations."""
    override = os.environ.get("NETSEC_CVE_CURATED_PATH")
    return Path(override).expanduser() if override else CURATED_TABLE_PATH


def _load_curated_table() -> tuple[dict[str, Any], ...]:
    """Load the reviewed CVE baseline from configs/shared/cve-curated.json.

    The baseline is a data file (not code) so the system can maintain it:
    learned external mappings are reviewed and written back here by the
    operator, or stay in the learned store until approved.  The file is the
    single source of truth: a missing or malformed baseline raises instead of
    silently degrading to an embedded copy."""
    global _curated_table_cache
    path = _curated_path()
    now = time.time()
    if _curated_table_cache is not None:
        cached_path, rows, loaded_at = _curated_table_cache
        try:
            mtime = path.stat().st_mtime
        except OSError:
            mtime = 0.0
        if cached_path == str(path) and now - loaded_at < 60.0 and mtime <= loaded_at:
            return rows
    try:
        payload_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise FileNotFoundError(
            f"curated CVE baseline missing at {path}; "
            f"set NETSEC_CVE_CURATED_PATH to an existing data file"
        ) from exc
    try:
        payload = json.loads(payload_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"curated CVE baseline {path} is not valid JSON: {exc}") from exc
    entries = payload.get("entries") if isinstance(payload, dict) else None
    if not isinstance(entries, list):
        raise ValueError(f"curated CVE baseline {path} must contain an 'entries' list")
    # A valid (possibly empty) data file is the authoritative baseline; an
    # empty file means an empty baseline, never an embedded fallback.
    rows: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict) or not str(entry.get("component") or ""):
            continue
        rows.append(
            {
                "component": str(entry["component"]).strip().lower(),
                "versions": tuple(str(item) for item in (entry.get("versions") or ()) if str(item).strip()),
                "cves": tuple(
                    {
                        "id": str(cve.get("id") or ""),
                        "severity": str(cve.get("severity") or "unknown"),
                        "summary": str(cve.get("summary") or ""),
                    }
                    for cve in (entry.get("cves") or ())
                    if isinstance(cve, dict) and str(cve.get("id") or "")
                ),
            }
        )
    _curated_table_cache = (str(path), tuple(rows), time.time())
    return tuple(rows)


def _learned_path() -> Path:
    """Learned CVE store location, overridable for tests/installations."""
    override = os.environ.get("NETSEC_CVE_LEARNED_PATH")
    return Path(override).expanduser() if override else LEARNED_CVE_PATH


def _merge_into_curated(component: str, versions: list[str], cves: list[dict[str, Any]]) -> None:
    """Persist an approved learned mapping into the reviewed baseline file.

    Approval means the mapping is now part of configs/shared/cve-curated.json, not
    just a runtime flag, so it survives resets and is auditable as baseline."""
    path = _curated_path()
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        payload = {"schema_version": "netsec.cve_curated/1", "entries": []}
    entries = payload.get("entries") if isinstance(payload, dict) else []
    if not isinstance(entries, list):
        entries = []
    component_key = component.strip().lower()
    target = next((e for e in entries if isinstance(e, dict) and str(e.get("component") or "").strip().lower() == component_key), None)
    if target is None:
        target = {"component": component_key, "versions": [], "cves": []}
        entries.append(target)
    existing_versions = {str(v) for v in target.get("versions") or ()}
    existing_cves = {str(c.get("id") or "") for c in (target.get("cves") or ()) if isinstance(c, dict)}
    target["versions"] = sorted({*existing_versions, *[str(v) for v in versions if str(v)]})
    merged_cves = list(target.get("cves") or [])
    for cve in cves:
        cve_id = str(cve.get("id") or "").strip().upper() if isinstance(cve, dict) else ""
        if not isinstance(cve, dict) or not CVE_ID_RE.fullmatch(cve_id) or cve_id in existing_cves:
            continue
        merged_cves.append(
            {
                "id": cve_id,
                "severity": str(cve.get("severity") or "unknown"),
                "summary": str(cve.get("summary") or ""),
            }
        )
        existing_cves.add(cve_id)
    target["cves"] = merged_cves
    payload["entries"] = entries
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(f"{path.suffix}.tmp")
    temporary.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        temporary.replace(path)
    except PermissionError:
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def _read_learned_entries() -> list[dict[str, Any]]:
    """Read auto-learned external component->CVE mappings (candidate/approved)."""
    path = _learned_path()
    if not path.is_file():
        return []
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    return [item for item in (payload if isinstance(payload, list) else []) if isinstance(item, dict)]


def _approved_learned_cve_ids(component: str, version: str) -> set[str]:
    """Return approved CVE ids matching one component/version pair."""
    component_key = str(component or "").strip().lower()
    version_key = str(version or "").strip()
    ids: set[str] = set()
    for entry in _read_learned_entries():
        if str(entry.get("status") or "") != "approved":
            continue
        if str(entry.get("component") or "").strip().lower() != component_key:
            continue
        versions = tuple(str(item) for item in (entry.get("versions") or ()) if str(item).strip())
        if version_key and versions and not any(_version_matches(version_key, prefix) for prefix in versions):
            continue
        for cve in entry.get("cves") or ():
            if isinstance(cve, dict):
                cve_id = str(cve.get("id") or "").strip().upper()
                if CVE_ID_RE.fullmatch(cve_id):
                    ids.add(cve_id)
    return ids


def _write_learned_entries(entries: list[dict[str, Any]]) -> None:
    path = _learned_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(f"{path.suffix}.tmp")
    temporary.write_text(json.dumps(entries, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        temporary.replace(path)
    except PermissionError:
        path.write_text(json.dumps(entries, ensure_ascii=False, indent=2), encoding="utf-8")


def _component_has_cve(rows: tuple[dict[str, Any], ...], component: str, cve_id: str) -> bool:
    component_key = component.strip().lower()
    for row in rows:
        if row["component"] != component_key:
            continue
        if any(str(cve.get("id") or "") == cve_id for cve in row["cves"]):
            return True
    return False


def _learn_external_candidates(candidates: tuple[dict[str, Any], ...]) -> None:
    """Auto-maintain the baseline: persist external CVE mappings the curated
    table does not yet know, so the next lookup of the same component is fast,
    offline and deterministic without hand-editing code."""
    curated = _load_curated_table()
    entries = _read_learned_entries()
    changed = False
    import re as _re
    cve_pattern = _re.compile(r"CVE-\d{4}-\d{4,}", _re.IGNORECASE)
    for item in candidates:
        source = str(item.get("source") or "")
        if source in {"local_curated", "learned"}:
            continue
        component = str(item.get("component") or "").strip().lower()
        cve_id = str(item.get("cve_id") or "")
        if not component or not cve_id or not cve_pattern.fullmatch(cve_id):
            continue
        if len(component) > 120:
            continue
        if _component_has_cve(curated, component, cve_id):
            continue
        existing = next(
            (
                e
                for e in entries
                if str(e.get("component") or "").strip().lower() == component
                and any(str(c.get("id") or "") == cve_id for c in (e.get("cves") or ()))
            ),
            None,
        )
        if existing is not None:
            continue
        entries.append(
            {
                "entry_id": f"learned-{hashlib.sha256(f'{component}:{cve_id}'.encode()).hexdigest()[:16]}",
                "component": component,
                "versions": [str(item.get("version") or "")] if str(item.get("version") or "") else [],
                "cves": [
                    {
                        "id": cve_id,
                        "severity": str(item.get("severity") or "unknown"),
                        "summary": str(item.get("summary") or "")[:1200],
                    }
                ],
                "source": source,
                "status": "candidate",
                "learned_at": datetime.now(timezone.utc).isoformat(),
            }
        )
        changed = True
    if changed:
        _write_learned_entries(entries)


def lookup_cve_candidates(
    component: str,
    version: str,
    *,
    knowledge_lookup: Callable[[str, str], list[dict[str, Any]]] | None = None,
) -> tuple[dict[str, Any], ...]:
    """Return CVE candidates from the reviewed baseline (curated + approved
    learned) and optional knowledge source."""

    component_key = component.strip().lower()
    version_key = version.strip()
    results: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    def add_candidate(item: dict[str, Any], *, source: str | None = None) -> None:
        cve_id = str(item.get("cve_id") or "").strip().upper()
        if not CVE_ID_RE.fullmatch(cve_id) or cve_id in seen_ids:
            return
        seen_ids.add(cve_id)
        results.append(
            {
                "cve_id": cve_id,
                "severity": str(item.get("severity") or "unknown"),
                "summary": str(item.get("summary") or "")[:1200],
                "source": str(source or item.get("source") or "local_curated"),
                "confidence": str(item.get("confidence") or "medium"),
                **(
                    {
                        "component": component_key,
                        "version": version_key,
                    }
                    if source == "knowledge"
                    else {}
                ),
            }
        )
    table_rows = _load_curated_table()
    approved_learned = [
        entry for entry in _read_learned_entries() if str(entry.get("status") or "") == "approved"
    ]
    baseline_rows = list(table_rows)
    for entry in approved_learned:
        baseline_rows.append(
            {
                "component": str(entry.get("component") or "").strip().lower(),
                "versions": tuple(str(item) for item in (entry.get("versions") or ()) if str(item)),
                "cves": tuple(dict(cve) for cve in (entry.get("cves") or ()) if isinstance(cve, dict)),
                "source": str(entry.get("source") or "learned"),
            }
        )
    for row in baseline_rows:
        if row["component"] != component_key:
            continue
        if any(_version_matches(version_key, prefix) for prefix in row["versions"]):
            row_source = str(row.get("source") or "local_curated")
            for cve in row["cves"]:
                add_candidate(
                    {
                        "cve_id": cve.get("id"),
                        "severity": cve.get("severity"),
                        "summary": cve.get("summary"),
                    },
                    source=row_source,
                )
    if knowledge_lookup is not None:
        try:
            external = knowledge_lookup(component_key, version_key)
        except Exception:
            external = ()
        for item in external if isinstance(external, (list, tuple)) else ():
            if not isinstance(item, dict) or not str(item.get("cve_id") or ""):
                continue
            add_candidate(item, source="knowledge")
    _learn_external_candidates(tuple(results))
    return tuple(results)


def _version_matches(version: str, prefix: str) -> bool:
    version = version.strip()
    prefix = prefix.strip()
    if not version or not prefix:
        return False
    if version == prefix:
        return True
    if version.startswith(prefix + "."):
        return True
    return prefix.count(".") >= 2 and version.startswith(prefix)


def _as_utc(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    try:
        return datetime.fromisoformat(str(value))
    except (ValueError, TypeError):
        return None





class _Document(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = CVE_INTEL_SCHEMA_VERSION
    candidates: tuple[CveCandidate, ...] = Field(default_factory=tuple)
    cache: dict[str, dict[str, Any]] = Field(default_factory=dict)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
