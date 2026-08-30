"""Report mapping from WorkspaceState (V2-C-4 pure functions).

These functions stay intentionally free of legacy report imports so they can be
used both by the workspace-only endpoints and by the legacy report builder when
the V2 state machine is enabled.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from netsec_v2_contracts import (
    EvidenceReference,
    EvidenceStage,
    EvidenceType,
    TargetBinding,
)

from .workspace_state import CONFIRMED, WorkspaceState
from .evidence_promotion import _collapse_text, _command_to_text, _facts_to_text, _looks_like_raw_output


def _evidence_summary(evidence: dict[str, Any]) -> str:
    """Return a human-readable evidence summary, never a raw HTTP/HTML dump."""
    facts = _facts_to_text(evidence.get("key_facts"))
    if facts and not _looks_like_raw_output(facts):
        return facts[:600]

    summary = _collapse_text(evidence.get("summary"), 600)
    if summary and not _looks_like_raw_output(summary):
        return summary

    tool_id = _collapse_text(evidence.get("tool_id"), 80)
    target = _collapse_text(evidence.get("target") or evidence.get("url"), 160)
    if tool_id:
        return f"{tool_id} observation{(' for ' + target) if target else ''}."
    return "Tool observation."


_CATEGORY_LABELS: dict[str, tuple[str, str]] = {
    "sqli": ("SQL Injection", "SQL 注入"),
    "xss": ("Cross-Site Scripting", "跨站脚本"),
    "command_injection": ("Command Injection / RCE", "命令注入 / 远程代码执行"),
    "rce": ("Remote Code Execution", "远程代码执行"),
    "upload": ("Unrestricted File Upload", "任意文件上传"),
    "lfi": ("Local File Inclusion / Path Traversal", "本地文件包含 / 路径遍历"),
    "csrf": ("Cross-Site Request Forgery", "跨站请求伪造"),
    "auth": ("Authentication Weakness", "认证缺陷"),
    "default_credentials": ("Default Credentials", "默认凭据"),
    "information_disclosure": ("Information Disclosure", "信息泄露"),
    "other": ("Security Finding", "安全发现"),
}

_RISK_BY_CATEGORY: dict[str, str] = {
    "sqli": "high",
    "command_injection": "critical",
    "rce": "critical",
    "upload": "high",
    "lfi": "high",
    "csrf": "medium",
    "xss": "medium",
    "auth": "medium",
    "default_credentials": "medium",
    "information_disclosure": "low",
    "other": "medium",
}


def _category_for_ref(value: str) -> str:
    lowered = str(value or "").lower()
    for token, category in (
        ("sqli", "sqli"),
        ("xss", "xss"),
        ("command", "command_injection"),
        ("exec", "command_injection"),
        ("rce", "rce"),
        ("upload", "upload"),
        ("lfi", "lfi"),
        ("file-inclusion", "lfi"),
        ("path-traversal", "lfi"),
        ("csrf", "csrf"),
        ("login", "auth"),
        ("cred", "auth"),
        ("default", "default_credentials"),
        ("auth", "auth"),
    ):
        if token in lowered:
            return category
    return "other"


def _evidence_parts(state: WorkspaceState, refs: list[str]) -> dict[str, Any]:
    parts = {"summary": "", "target": "", "method": "", "artifact_uris": [], "command": ""}
    summaries: list[str] = []
    targets: list[str] = []
    methods: list[str] = []
    artifacts: list[str] = []
    commands: list[str] = []
    for ref in refs:
        evidence = state.evidence.get(ref)
        if not isinstance(evidence, dict):
            continue
        summary = _evidence_summary(evidence)
        if summary:
            summaries.append(summary)
        target = str(evidence.get("target") or evidence.get("url") or "").strip()
        if target:
            targets.append(target)
        method = str(evidence.get("method") or "").strip().upper()
        if method:
            methods.append(method)
        artifact = str(evidence.get("artifact_uri") or "").strip()
        if artifact:
            artifacts.append(artifact)
        command = _command_to_text(evidence.get("command"))
        if command:
            commands.append(command)
    parts["summary"] = " ".join(dict.fromkeys(summaries))[:600]
    parts["target"] = next(iter(targets), "")
    parts["method"] = next(iter(methods), "")
    parts["artifact_uris"] = list(dict.fromkeys(artifacts))
    parts["command"] = next(iter(commands), "")
    return parts


def _clean_refs(refs: Any) -> list[str]:
    return [
        str(ref).strip()
        for ref in (refs or ())
        if str(ref).strip() and str(ref).strip().lower() != "none"
    ]


def _title_for_finding(finding_id: str, category: str) -> str:
    explicit = str(finding_id or "").strip()
    label = _CATEGORY_LABELS.get(category)
    label_en = label[0] if label else "Security Finding"
    if explicit and ":" in explicit:
        suffix = explicit.rsplit(":", 1)[-1].strip()
        if suffix and suffix.lower() != "none":
            return f"{label_en} ({suffix})"
    return label_en


def _finding_items(state: WorkspaceState) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for finding_id, finding in state.findings.items():
        if finding.get("status") != CONFIRMED:
            continue
        category = str(finding.get("category") or _category_for_ref(finding_id))
        evidence_refs = _clean_refs(finding.get("evidence_refs"))
        evidence = _evidence_parts(state, evidence_refs)
        items.append({
            "finding_id": finding_id,
            "title": str(finding.get("title") or _title_for_finding(finding_id, category)),
            "category": category,
            "risk_level": str(finding.get("level") or _RISK_BY_CATEGORY.get(category, "medium")),
            "target": str(finding.get("target") or evidence["target"]),
            "evidence_ids": evidence_refs,
            "summary": evidence["summary"],
            "verified": True,
        })
    for channel_id, channel in state.channels.items():
        if getattr(channel, "status", "") != CONFIRMED:
            continue
        category = str(getattr(channel, "category", "") or _category_for_ref(channel_id))
        evidence_refs = _clean_refs(getattr(channel, "evidence_refs", ()))
        evidence = _evidence_parts(state, evidence_refs)
        items.append({
            "finding_id": channel_id,
            "title": _title_for_finding(channel_id, category),
            "category": category,
            "risk_level": _RISK_BY_CATEGORY.get(category, "medium"),
            "target": str(getattr(channel, "target", "") or evidence["target"]),
            "evidence_ids": evidence_refs,
            "summary": evidence["summary"],
            "verified": True,
        })
    return items


def report_findings_from_state(state: WorkspaceState) -> list[dict[str, Any]]:
    return _finding_items(state)


def workspace_validation_findings(state: WorkspaceState) -> list[dict[str, Any]]:
    """Map confirmed workspace findings to legacy host-validation report rows.

    The row shape intentionally matches what ``reporting.build_engagement_report``
    already consumes from the old ``agent_runtime.tool_loop_turn_recorded``
    stream, so a V2 state-machine run can flow through the same mature report
    template without teaching the legacy builder a second report dialect.
    """
    rows: list[dict[str, Any]] = []
    for finding_id, finding in state.findings.items():
        if finding.get("status") != CONFIRMED:
            continue
        category = str(finding.get("category") or _category_for_ref(finding_id))
        evidence_refs = _clean_refs(finding.get("evidence_refs"))
        evidence = _evidence_parts(state, evidence_refs)
        validation_depth = str(finding.get("validation_depth") or "l5_impact")
        title = str(finding.get("title") or _title_for_finding(finding_id, category))
        rows.append({
            "task_id": "",
            "status": "completed",
            "channel": validation_depth,
            "finding_id": finding_id,
            "title": title,
            "category": category,
            "risk_level": str(finding.get("level") or _RISK_BY_CATEGORY.get(category, "medium")),
            "target": str(finding.get("target") or evidence["target"]),
            "param": "",
            "method": evidence["method"],
            "proof_refs": [finding_id],
            "proof_type": "workspace",
            "note": "",
            "summary": evidence["summary"] or title,
            "evidence_refs": evidence_refs,
            "artifact_uris": evidence["artifact_uris"],
            "poc": evidence["command"] or evidence["summary"],
            "repro": evidence["command"],
        })
    for channel_id, channel in state.channels.items():
        if getattr(channel, "status", "") != CONFIRMED:
            continue
        category = str(getattr(channel, "category", "") or _category_for_ref(channel_id))
        evidence_refs = _clean_refs(getattr(channel, "evidence_refs", ()))
        evidence = _evidence_parts(state, evidence_refs)
        validation_depth = str(getattr(channel, "validation_depth", "") or "l5_impact")
        rows.append({
            "task_id": "",
            "status": "completed",
            "channel": validation_depth,
            "finding_id": channel_id,
            "title": _title_for_finding(channel_id, category),
            "category": category,
            "risk_level": _RISK_BY_CATEGORY.get(category, "medium"),
            "target": str(getattr(channel, "target", "") or evidence["target"]),
            "param": "",
            "method": evidence["method"],
            "proof_refs": [channel_id],
            "proof_type": "workspace",
            "note": "",
            "summary": evidence["summary"] or _title_for_finding(channel_id, category),
            "evidence_refs": evidence_refs,
            "artifact_uris": evidence["artifact_uris"],
            "poc": evidence["command"] or evidence["summary"],
            "repro": evidence["command"],
        })
    return rows


def workspace_evidence_refs(state: WorkspaceState) -> list[EvidenceReference]:
    """Return contract-shaped evidence refs for the V2 workspace evidence store.

    Workspace tool envelopes are already evidence facts; this conversion lets
    the existing Evidence Explorer render them next to legacy Stage-1/Stage-2
    refs without a second evidence model.
    """
    refs: list[EvidenceReference] = []
    for evidence_id, evidence in state.evidence.items():
        if not isinstance(evidence, dict):
            continue
        target_binding = evidence.get("target_binding") or {}
        target_url = str(evidence.get("url") or evidence.get("target") or "").strip()
        if isinstance(target_binding, dict) and not target_binding.get("url") and target_url:
            target_binding = {**target_binding, "url": target_url}
        try:
            binding = TargetBinding.model_validate(target_binding)
        except Exception:
            binding = TargetBinding(url=target_url or None)
        artifact_uri = str(evidence.get("artifact_uri") or "").strip() or f"workspace://evidence/{evidence_id}"
        observed_at = evidence.get("observed_at") or ""
        try:
            observed = datetime.fromisoformat(str(observed_at).replace("Z", "+00:00"))
        except (TypeError, ValueError):
            observed = datetime.now(timezone.utc)
        refs.append(
            EvidenceReference(
                evidence_id=str(evidence_id),
                stage=EvidenceStage.HOST_PENTEST,
                target_binding=binding,
                artifact_uri=artifact_uri,
                evidence_type=EvidenceType.RAW_OUTPUT,
                observed_at=observed,
                confidence=1.0,
            )
        )
    return refs
