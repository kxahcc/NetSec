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
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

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


@dataclass(frozen=True)
class DistillOutcome:
    """What one distillation pass did -- including what it could not do.

    ``added`` is the number of new stored entries.  The payload numbers are separate
    because "no payload was learned" has three very different causes: the model read the
    proof and said there was no payload, the model could not be asked at all, or the
    model's answer did not survive the structural checks.  Only naming them separately
    keeps a silent zero from looking like a clean zero (I6.5).
    """

    added: int = 0
    payloads_declared: int = 0
    payloads_unverifiable: int = 0
    gap_reasons: tuple[str, ...] = ()


#: How many confirmed rows one pass offers to the model.  The call happens after the run
#: (learning lives in the shell, behind the review gate), so the bound is not about the
#: run's budget but about not turning a forty-finding run into forty post-run calls; the
#: rows left over are counted as an explicit gap rather than dropped quietly.
MAX_MODEL_EXTRACTIONS = 8


def payload_extraction_packet(finding: Mapping[str, Any]) -> dict[str, Any]:
    """The material the model reads when asked which value was the payload.

    The recorded proof text plus the identity of the finding -- nothing else.  The
    platform does not tell it which parameter names or markers to look for, because
    that list is exactly what used to make an ordinary ``user=`` payload invisible.
    """

    return {
        "title": str(finding.get("title") or "")[:300],
        "category": str(finding.get("category") or ""),
        "cwe": str(finding.get("cwe") or ""),
        "target": str(finding.get("target") or finding.get("url") or ""),
        "poc": str(finding.get("poc") or finding.get("test_command") or "")[:2000],
        "repro": str(finding.get("repro") or "")[:2000],
        "evidence_refs": [str(ref) for ref in (finding.get("evidence_refs") or ())][:12],
    }


def payload_extraction_prompt(packet: Mapping[str, Any]) -> str:
    """Ask the model which value in this recorded proof was the payload.

    The answer is a list of ``{value, parameter, evidence_ref, why}``.  An empty list is
    a legitimate answer ("this proof carries no payload -- it is a readback of a
    configuration") and is treated as a declaration, not as a silence to be filled in.
    """

    return "\n".join(
        [
            "You are recording what a finished, confirmed test actually sent.",
            "Read the recorded proof below and answer with strict JSON only: a list of "
            "objects, each {value, parameter, evidence_ref, why}.",
            "value = the exact string that carried the exploit (already decoded if it was "
            "URL-encoded); parameter = the field or query parameter it was sent in (empty "
            "string if it was a path segment or a header); evidence_ref = the reference id "
            "you read it from; why = one sentence naming what it demonstrated.",
            "If this proof carries no payload at all, answer with an empty list -- do not "
            "invent one.",
            "",
            json.dumps(dict(packet), ensure_ascii=False, sort_keys=True),
            "",
        ]
    )


def _recorded_proof_text(finding: Mapping[str, Any]) -> str:
    parts = (
        finding.get("poc"),
        finding.get("test_command"),
        finding.get("repro"),
        finding.get("artifact_text"),
    )
    return " ".join(str(part) for part in parts if part)


def validate_payload_declarations(
    finding: Mapping[str, Any],
    declared: Any,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Structural checks on the model's answer -- never a rewrite of it.

    What the platform may check is whether the answer is *about this proof*: the value
    has to appear in the recorded text (or be cited to an artifact reference the finding
    really carries), and a named parameter has to appear in the same text.  What the
    platform may not do is decide the payload from a class table.
    """

    text = _recorded_proof_text(finding)
    refs = {str(ref) for ref in (finding.get("evidence_refs") or ()) if str(ref).strip()}
    rows: list[dict[str, Any]] = []
    reasons: list[str] = []
    items: Sequence[Any]
    if isinstance(declared, Mapping):
        items = (declared,)
    elif isinstance(declared, (list, tuple)):
        items = declared
    else:
        items = ()
    for item in items:
        if not isinstance(item, Mapping):
            reasons.append("payload_declaration_not_an_object")
            continue
        value = str(item.get("value") or "").strip()
        parameter = str(item.get("parameter") or "").strip()
        ref = str(item.get("evidence_ref") or "").strip()
        if not (2 <= len(value) <= 2000):
            reasons.append("payload_declaration_without_usable_value")
            continue
        quoted = bool(ref and ref in refs)
        if value not in text and not quoted:
            reasons.append("payload_declaration_value_not_in_recorded_proof")
            continue
        if parameter and parameter not in text:
            reasons.append("payload_declaration_parameter_not_in_recorded_proof")
            continue
        if ref and refs and ref not in refs:
            reasons.append("payload_declaration_evidence_ref_unknown")
            continue
        rows.append(
            {
                "value": value,
                "parameter": parameter,
                "evidence_ref": ref,
                "why": str(item.get("why") or "")[:400],
                "source": "model_declared",
            }
        )
    return rows[:8], reasons


def extract_payload_declarations(
    finding: Mapping[str, Any],
    *,
    extractor: Callable[[Mapping[str, Any]], Any] | None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Ask the model what this proof sent, then check the answer structurally."""

    if not _recorded_proof_text(finding).strip():
        return [], ["payload_extraction_gap:no_recorded_proof"]
    if extractor is None:
        return [], ["payload_extraction_gap:no_model"]
    try:
        declared = extractor(payload_extraction_packet(finding))
    except Exception as exc:  # noqa: BLE001 - a failed call is a named reason
        return [], [f"payload_extraction_gap:model_call_failed:{type(exc).__name__}"]
    rows, reasons = validate_payload_declarations(finding, declared)
    if not rows and not reasons:
        return [], ["payload_extraction_gap:model_declared_no_payload"]
    return rows, reasons


def distill_evidence_learned(
    *,
    engagement_id: str,
    host_run: Any,
    findings: Iterable[dict[str, Any]],
    technologies: list[str] | None = None,
    payload_extractor: Callable[[Mapping[str, Any]], Any] | None = None,
) -> DistillOutcome:
    """Distill confirmed findings into learned pattern and payload candidates.

    The pattern half is a projection of what the run recorded.  The payload half used to
    be a per-class regex over the proof text -- SQLi looked for ``id=``, XSS for four
    parameter names, command execution for ``ip=`` -- so a real payload sent as ``user=``
    was invisible and the store filled with whatever the table happened to recognise.
    Now the model reads the recorded proof and names the payload, and the platform only
    checks that the answer is about *this* proof (I6.5).
    """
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
    payloads_declared = 0
    payloads_unverifiable = 0
    gap_reasons: list[str] = []
    extractions_used = 0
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
        if extractions_used >= MAX_MODEL_EXTRACTIONS:
            gap_reasons.append("payload_extraction_gap:extraction_budget_exhausted")
        else:
            extractions_used += 1
            rows, reasons = extract_payload_declarations(finding, extractor=payload_extractor)
            gap_reasons.extend(reasons)
            payloads_unverifiable += sum(
                1 for reason in reasons if reason.startswith("payload_declaration")
            )
            for row in rows:
                payload_candidates.append(
                    {
                        "payload_class": category or "custom",
                        "value": row["value"],
                        "parameter": row.get("parameter", ""),
                        "evidence_ref": row.get("evidence_ref", ""),
                        "source": row.get("source", "model_declared"),
                    }
                )
                payloads_declared += 1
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
    return DistillOutcome(
        added=added,
        payloads_declared=payloads_declared,
        payloads_unverifiable=payloads_unverifiable,
        gap_reasons=tuple(dict.fromkeys(gap_reasons)),
    )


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
            + "\n（如果其中某条影响了你的判断，在 `source_usage` 里用 `sources: [\"experience\"]` "
            "标注，并在 `outcome` 里写上它的名字——这样“经验被复用”才是可追溯的读数，"
            "而不是只看它被打印过。）"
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
