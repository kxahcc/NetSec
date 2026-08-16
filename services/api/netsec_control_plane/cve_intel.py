"""Fingerprint -> CVE intelligence closed loop.

When a fingerprint identifies a component and version, the platform consults
CVE intelligence (a built-in curated table now; knowledge/MCP adapters can be
hooked later) and records candidates so known-vulnerable versions never slip
through Stage 2.  Lookups are cached per engagement to avoid repeated cost.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator


CVE_INTEL_SCHEMA_VERSION = "netsec.cve_intel/1"
CACHE_TTL_SECONDS = 24 * 3600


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


class CveLookupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    component: str = Field(min_length=1, max_length=200)
    version: str = Field(default="", max_length=200)
    fingerprint_snapshot: dict[str, Any] = Field(default_factory=dict)
    reason: str = Field(default="", max_length=1200)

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

    def __init__(self, path: str | Path = "runtime/state/cve-intel.json") -> None:
        self.path = Path(path)
        self._lock = threading.RLock()

    def lookup(
        self,
        engagement_id: str,
        request: CveLookupRequest,
        *,
        knowledge_lookup: Callable[[str, str], list[dict[str, Any]]] | None = None,
    ) -> CveLookupResponse:
        key = f"{request.component.strip().lower()}|{request.version.strip()}"
        now = datetime.now(timezone.utc)
        with self._lock:
            document = self._read()
            cached = document.cache.get(key)
            if cached is not None:
                checked_at = _as_utc(cached.get("checked_at"))
                if checked_at is not None and now - checked_at < timedelta(seconds=CACHE_TTL_SECONDS):
                    rows = list(document.candidates)
                    cached_ids = {str(item) for item in cached.get("candidates", ())}
                    rows = [
                        row
                        for row in rows
                        if row.engagement_id == engagement_id and row.candidate_id in cached_ids
                    ]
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
            return _Document(candidates=(), cache={})

    def _write(self, document: Any) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(f"{self.path.suffix}.tmp")
        temporary.write_text(
            json.dumps(document.model_dump(mode="json"), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        temporary.replace(self.path)


def lookup_cve_candidates(
    component: str,
    version: str,
    *,
    knowledge_lookup: Callable[[str, str], list[dict[str, Any]]] | None = None,
) -> tuple[dict[str, Any], ...]:
    """Return CVE candidates from the curated table and optional knowledge source."""

    component_key = component.strip().lower()
    version_key = version.strip()
    results: list[dict[str, Any]] = []
    for row in _CURATED_CVE_TABLE:
        if row["component"] != component_key:
            continue
        if any(_version_matches(version_key, prefix) for prefix in row["versions"]):
            for cve in row["cves"]:
                results.append(
                    {
                        "cve_id": cve["id"],
                        "severity": cve["severity"],
                        "summary": cve["summary"],
                        "source": "local_curated",
                        "confidence": "medium",
                    }
                )
    if knowledge_lookup is not None:
        try:
            external = knowledge_lookup(component_key, version_key)
        except Exception:
            external = ()
        for item in external if isinstance(external, (list, tuple)) else ():
            if not isinstance(item, dict) or not str(item.get("cve_id") or ""):
                continue
            results.append(
                {
                    "cve_id": str(item["cve_id"]),
                    "severity": str(item.get("severity") or "unknown"),
                    "summary": str(item.get("summary") or "")[:1200],
                    "source": str(item.get("source") or "knowledge"),
                    "confidence": str(item.get("confidence") or "low"),
                }
            )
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


_CURATED_CVE_TABLE: tuple[dict[str, Any], ...] = (
    {
        "component": "jquery",
        "versions": ("1.11", "1.12", "2.2", "3.0", "3.1", "3.2", "3.3", "3.4"),
        "cves": (
            {"id": "CVE-2020-11022", "severity": "high", "summary": "jQuery <3.5.0 XSS in htmlPrefilter"},
            {"id": "CVE-2020-11023", "severity": "high", "summary": "jQuery <3.5.0 XSS in .html()"},
        ),
    },
    {
        "component": "apache-httpd",
        "versions": ("2.4.49", "2.4.50"),
        "cves": (
            {"id": "CVE-2021-41773", "severity": "critical", "summary": "Apache HTTP Server path traversal/RCE"},
            {"id": "CVE-2021-42013", "severity": "critical", "summary": "Apache HTTP Server path traversal RCE bypass"},
        ),
    },
    {
        "component": "openssh",
        "versions": ("7.2", "7.4", "7.6", "8.0", "8.5"),
        "cves": (
            {"id": "CVE-2024-6387", "severity": "critical", "summary": "OpenSSH regreSSHion RCE (glibc x86-64)"},
        ),
    },
    {
        "component": "phpmyadmin",
        "versions": ("4.9", "5.0", "5.1"),
        "cves": (
            {"id": "CVE-2023-25727", "severity": "medium", "summary": "phpMyAdmin stored XSS"},
        ),
    },
    {
        "component": "wordpress",
        "versions": ("5.6", "5.7", "5.8", "5.9", "6.0", "6.1", "6.2", "6.3"),
        "cves": (
            {"id": "CVE-2023-2982", "severity": "high", "summary": "WordPress TinyMCE XSS"},
        ),
    },
    {
        "component": "php",
        "versions": ("5.6", "7.0", "7.1", "7.2", "7.3", "7.4"),
        "cves": (
            {"id": "CVE-2019-11043", "severity": "critical", "summary": "PHP-FPM env_path_info RCE"},
        ),
    },
    {
        "component": "nginx",
        "versions": ("1.20", "1.21", "1.22", "1.23"),
        "cves": (
            {"id": "CVE-2022-41741", "severity": "high", "summary": "nginx mp4 module memory corruption"},
        ),
    },
    {
        "component": "tomcat",
        "versions": ("8.5", "9.0", "10.0", "10.1"),
        "cves": (
            {"id": "CVE-2025-24813", "severity": "critical", "summary": "Apache Tomcat path traversal RCE"},
            {"id": "CVE-2024-50379", "severity": "critical", "summary": "Apache Tomcat TOCTOU JSP RCE"},
        ),
    },
    {
        "component": "spring-boot",
        "versions": ("2.6", "2.7", "3.0", "3.1", "3.2"),
        "cves": (
            {"id": "CVE-2024-22243", "severity": "medium", "summary": "Spring Framework open redirect"},
        ),
    },
    {
        "component": "log4j",
        "versions": ("2.0", "2.14", "2.15", "2.16", "2.17"),
        "cves": (
            {"id": "CVE-2021-44228", "severity": "critical", "summary": "Log4Shell JNDI RCE"},
        ),
    },
    {
        "component": "openssl",
        "versions": ("1.0.1", "1.0.2", "1.1.1", "3.0"),
        "cves": (
            {"id": "CVE-2022-3602", "severity": "high", "summary": "OpenSSL X.509 email address buffer overflow"},
        ),
    },
    {
        "component": "exim",
        "versions": ("4.90", "4.92", "4.93", "4.94"),
        "cves": (
            {"id": "CVE-2019-15846", "severity": "critical", "summary": "Exim string_vformat RCE"},
        ),
    },
    {
        "component": "solr",
        "versions": ("8.11", "8.10", "8.9", "8.8", "8.7"),
        "cves": (
            {"id": "CVE-2021-44228", "severity": "critical", "summary": "Log4Shell JNDI RCE via bundled log4j 2.x"},
            {"id": "CVE-2019-17558", "severity": "critical", "summary": "Apache Solr Velocity template RCE"},
        ),
    },
    {
        "component": "bash",
        "versions": ("4.3", "4.2", "4.1", "4.0", "3.2", "3.1", "3.0"),
        "cves": (
            {"id": "CVE-2014-6271", "severity": "critical", "summary": "Shellshock environment variable function RCE"},
            {"id": "CVE-2014-7169", "severity": "high", "summary": "Shellshock bash parser memory corruption"},
        ),
    },
    {
        "component": "struts2",
        "versions": ("2.3.30", "2.3.31", "2.5"),
        "cves": (
            {"id": "CVE-2017-5638", "severity": "critical", "summary": "Apache Struts2 Content-Type OGNL RCE (S2-045)"},
        ),
    },
    {
        "component": "phpunit",
        "versions": ("5.6", "6.0", "6.5", "7.0", "7.5"),
        "cves": (
            {"id": "CVE-2018-1000001", "severity": "critical", "summary": "PHPUnit eval-stdin.php arbitrary code execution"},
        ),
    },
    {
        "component": "weblogic",
        "versions": ("10.3.6", "12.1.3", "12.2.1"),
        "cves": (
            {"id": "CVE-2017-10271", "severity": "critical", "summary": "Oracle WebLogic XMLDecoder RCE"},
            {"id": "CVE-2020-14882", "severity": "critical", "summary": "Oracle WebLogic Console unauth RCE"},
        ),
    },
)


class _Document(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = CVE_INTEL_SCHEMA_VERSION
    candidates: tuple[CveCandidate, ...] = Field(default_factory=tuple)
    cache: dict[str, dict[str, Any]] = Field(default_factory=dict)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
