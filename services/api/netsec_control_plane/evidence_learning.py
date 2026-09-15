# -*- coding: utf-8 -*-
"""Evidence-derived learning: confirmed findings -> reusable evidence-pattern
and payload candidates that later tests retrieve and reuse.

The learning loop is: test evidence (vulnerability patterns, PoC, validation
conditions) -> distill -> human review -> learned store -> reuse in later
tests.  Evidence patterns are deliberately separate from known-CVE
intelligence: they describe how this system verified a vulnerability class and
must never be represented as a CVE identifier.  This module provides the write
path (distill from confirmed findings) and the read path (pattern lookup +
model-visible suggestions).  It complements the external-MCP/curated CVE
learning and the agent-validated payload learning.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .payload_generator import auto_learn_payload_candidates

_PROJECT_ROOT = Path(__file__).resolve().parents[3]
EVIDENCE_LEARNED_PATH = _PROJECT_ROOT / "runtime" / "state" / "evidence-learned.json"


def _read_evidence_learned() -> list[dict[str, Any]]:
    if not EVIDENCE_LEARNED_PATH.is_file():
        return []
    try:
        data = json.loads(EVIDENCE_LEARNED_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    return [item for item in (data if isinstance(data, list) else []) if isinstance(item, dict)]


def _write_evidence_learned(entries: list[dict[str, Any]]) -> None:
    EVIDENCE_LEARNED_PATH.parent.mkdir(parents=True, exist_ok=True)
    EVIDENCE_LEARNED_PATH.write_text(
        json.dumps(entries, ensure_ascii=False, indent=2), encoding="utf-8"
    )


def _entry_id(component: str, category: str, cwe: str) -> str:
    digest = hashlib.sha256(f"{component}:{category}:{cwe}".encode()).hexdigest()[:16]
    return f"evidence-learned-{digest}"


def _extract_payload_candidates(category: str, poc: str, repro: str) -> list[str]:
    """Generic, category-level payload extraction from probe commands.

    These are language-level heuristics (not per-target rules): pull the
    actual value that carried the payload out of the recorded probe command so
    the learning loop stores real evidence, not full command dumps.
    """
    from urllib.parse import unquote
    blob = " ".join(str(x) for x in (poc, repro) if x)
    candidates: list[str] = []
    cat = str(category or "").lower().replace("-", "_")
    if "sqli" in cat or "blind" in cat:
        for m in re.finditer(r"id=([^&<\x22>]+)", blob, re.I):
            val = m.group(1)
            plain = unquote(val)
            if "\x27" in plain or "--" in plain or " or " in plain.lower():
                candidates.append(plain if plain != val else val)
    if "xss" in cat or cat == "xss":
        for m in re.finditer(r"(?:name|q|search|msg)=([^&<\x22>]+)", blob, re.I):
            val = m.group(1)
            plain = unquote(val)
            if "<script" in plain.lower() or "alert(" in plain.lower() or "svg" in plain.lower():
                candidates.append(plain if plain != val else val)
    if "command" in cat or "cmdi" in cat or "rce" in cat or "exec" in cat:
        for m in re.finditer(r"ip=([^&<\x22>]+?)(?:\s+https?://|\s*$)", blob, re.I):
            val = m.group(1)
            plain = unquote(val)
            if ";" in plain or "|" in plain or "$(" in plain or "`" in plain:
                candidates.append(plain if plain != val else val)
    if "lfi" in cat or "file" in cat or "path" in cat:
        for m in re.finditer(r"page=([^&<\x22>]+)", blob, re.I):
            val = m.group(1)
            plain = unquote(val)
            if ".." in plain or "etc/passwd" in plain.lower() or "file://" in plain.lower():
                candidates.append(plain if plain != val else val)
    out: list[str] = []
    for c in candidates:
        c = c.strip()
        if 2 <= len(c) <= 2000 and c not in out:
            out.append(c)
    return out[:8]


def distill_evidence_learned(
    *,
    engagement_id: str,
    host_run: Any,
    findings: Iterable[dict[str, Any]],
    technologies: list[str] | None = None,
) -> int:
    """Distill confirmed findings into learned pattern/CVE + payload
    candidates. Returns the number of new entries written."""
    if technologies is None:
        technologies = []
        try:
            for svc in (getattr(getattr(host_run, "handoff", None), "service_findings", None) or ()):
                techs = svc.get("technologies") if isinstance(svc, dict) else getattr(svc, "technologies", None)
                for tech in (techs or ()):
                    technologies.append(str(tech))
        except Exception:  # noqa: BLE001
            pass
    _TECH_FAMILIES = {
        "apache", "apache http server", "apache2", "nginx", "openresty", "caddy",
        "lighttpd", "iis", "php", "java", "python", "node", "nodejs", "tomcat",
        "jetty", "jboss", "wildfly", "wordpress", "django", "flask", "express",
        "ruby", "go", "golang", "redis", "mysql", "mariadb", "postgresql",
        "mongodb", "elasticsearch", "kubernetes", "docker",
    }
    components: list[tuple[str, list[str]]] = []
    for tech in technologies:
        m = re.match(r"^([^:/\s]+)", str(tech), re.I)
        if not m:
            continue
        name = m.group(1).strip().lower()
        if name not in _TECH_FAMILIES:
            continue
        vm = re.search(r"([0-9]+(?:\.[0-9]+){1,3})", str(tech))
        versions = [vm.group(1)] if vm else []
        existing = next((item for item in components if item[0] == name), None)
        if existing is None:
            components.append((name, versions))
        else:
            for v in versions:
                if v not in existing[1]:
                    existing[1].append(v)
    if not components:
        components = [("", [])]
    entries = _read_evidence_learned()
    existing = {str(e.get("entry_id") or "") for e in entries}
    added = 0
    payload_candidates: list[dict[str, Any]] = []
    for finding in findings:
        status = str(finding.get("status") or "").lower()
        if status not in {"completed", "succeeded", "confirmed", "ok"}:
            continue
        category = str(finding.get("category") or "").strip()
        cwe = str(finding.get("cwe") or "").strip()
        title = str(finding.get("title") or "").strip()
        if not category or not title:
            continue
        poc = str(finding.get("poc") or finding.get("test_command") or "")
        repro = str(finding.get("repro") or "")
        verification = (poc + " " + repro).strip()[:600]
        evidence_refs = [str(r) for r in (finding.get("evidence_refs") or ()) if r]
        for payload in _extract_payload_candidates(category, poc, repro):
            payload_candidates.append(
                {"payload_class": category or "custom", "value": payload, "source": "evidence_distill"}
            )
        for component, versions in components:
            entry_id = _entry_id(component, category, cwe)
            if entry_id in existing:
                continue
            entries.append(
                {
                    "schema_version": "netsec.evidence_learned/1",
                    "entry_id": entry_id,
                    "kind": "pattern",
                    "component": component,
                    "versions": versions,
                    "category": category,
                    "cwe": cwe,
                    "title": title[:240],
                    "verification": verification[:600],
                    "evidence_refs": evidence_refs[:12],
                    "source_engagement": engagement_id,
                    "source": "evidence_distill",
                    "status": "candidate",
                    "created_at": datetime.now(timezone.utc).isoformat(),
                }
            )
            existing.add(entry_id)
            added += 1
    if payload_candidates:
        added += auto_learn_payload_candidates(payload_candidates)
    if added:
        _write_evidence_learned(entries)
    return added


def evidence_learned_rows(component: str = "", version: str = "") -> tuple[dict[str, Any], ...]:
    """Return approved evidence patterns for lookup and guidance surfaces.

    These rows are intentionally not part of ``cve_lookup``.  A pattern may
    carry a CWE or vulnerability category, but neither is a CVE identifier.
    """
    component_key = str(component or "").strip().lower()
    version_key = str(version or "").strip()
    rows: list[dict[str, Any]] = []
    for entry in _read_evidence_learned():
        if str(entry.get("status") or "") != "approved":
            continue
        if component_key and str(entry.get("component") or "") != component_key:
            continue
        if version_key and entry.get("versions"):
            if not any(v == version_key for v in entry.get("versions") or ()):
                continue
        rows.append(entry)
    return tuple(rows)


def suggested_learning_summary(component: str = "", version: str = "") -> str:
    """Render separate model-visible sections for approved reusable learning."""
    # Policy enforcement point (review 06 §4.5): only an approved entry of a
    # provenance we control may guide *how* a test is performed.  Anything else
    # is skipped and counted, so a mis-stored row cannot silently become
    # methodology guidance inside the prompt.
    from .intel_policy import can_be_methodology

    candidate_rows = evidence_learned_rows(component, version)
    rows = [row for row in candidate_rows if can_be_methodology(row)]
    skipped = len(candidate_rows) - len(rows)
    pattern_lines: list[str] = []
    for r in rows[:8]:
        cwe = str(r.get("cwe") or "")
        verification = str(r.get("verification") or "").strip()
        refs = ", ".join(str(ref) for ref in (r.get("evidence_refs") or ())[:3])
        detail = f"; 验证条件：{verification[:180]}" if verification else ""
        evidence = f"; 证据：{refs}" if refs else ""
        pattern_lines.append(
            f"- 证据模式：{str(r.get('category') or '')} ({cwe or 'CWE 未记录'}) "
            f"{str(r.get('title') or '')[:80]}{detail}{evidence}"
        )
    sections: list[str] = []
    if skipped:
        sections.append(
            f"（已跳过 {skipped} 条未批准/来源不可作方法学的学习条目：仅已批准且由本系统运行或操作者导入"
            "的条目才能作为方法学指导。）"
        )
    if pattern_lines:
        sections.append(
            "已批准证据模式（仅用于验证指导，不是 CVE，也不会由 cve_lookup 返回）：\n"
            + "\n".join(pattern_lines)
        )
    try:
        from .payload_generator import _read_learned_payloads  # noqa: PLC0415
        payloads = [
            e for e in _read_learned_payloads() if str(e.get("status") or "") == "approved"
        ]
        if payloads:
            classes = sorted({str(e.get("payload_class") or "") for e in payloads})
            sections.append(
                f"已批准 Payload 学习（{len(payloads)} 条，类别：{', '.join(classes[:8])}；"
                "具体值须通过 payload_generate 获取并再次绑定目标证据）"
            )
    except Exception:  # noqa: BLE001 - payload hints are best-effort
        pass
    if not sections:
        return ""
    return "\n\n".join(sections)
