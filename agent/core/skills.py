from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from agent.core.run_state import RunState

_SKILL_SERVICE_ROOT = Path(__file__).resolve().parents[2] / "services" / "skill-service"
if str(_SKILL_SERVICE_ROOT) not in sys.path:
    sys.path.insert(0, str(_SKILL_SERVICE_ROOT))

from netsec_skill_service import NetSecSkill, SkillRegistry, SkillStatus  # noqa: E402


DEFAULT_SKILLS_ROOT = "artifacts/skills"


def load_skill_memory(
    *,
    skills_root: str | Path = DEFAULT_SKILLS_ROOT,
    names: list[str] | None = None,
    state: RunState | None = None,
    max_skills: int = 3,
    include_registry_skills: bool = False,
    registry: SkillRegistry | None = None,
) -> list[dict[str, Any]]:
    root = Path(skills_root)

    skill_dirs = []
    if names:
        skill_dirs = [root / name for name in names]
    elif root.exists():
        skill_dirs = [path for path in sorted(root.iterdir()) if path.is_dir()]

    loaded: list[dict[str, Any]] = []
    for path in skill_dirs:
        manifest_path = path / "skill.json"
        markdown_path = path / "SKILL.md"
        if not manifest_path.exists():
            continue
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        summary = _summarize_skill(path, manifest, markdown_path, state)
        loaded.append(summary)

    if include_registry_skills:
        loaded.extend(_load_registry_skills(state=state, registry=registry))

    loaded = _dedupe_loaded_skills(loaded)
    loaded.sort(key=lambda item: item.get("score", 0), reverse=True)
    return loaded[:max_skills]


def search_skills(
    *,
    query: str = "",
    skills_root: str | Path = DEFAULT_SKILLS_ROOT,
    state: RunState | None = None,
    max_results: int = 5,
    include_registry_skills: bool = False,
    registry: SkillRegistry | None = None,
) -> list[dict[str, Any]]:
    """Return ranked skill summaries for model-visible skill_search calls."""

    active_registry = registry or SkillRegistry()
    state_query = " ".join(
        item
        for item in (
            str(state.phase) if state is not None else "",
            str(state.intent.mode) if state is not None else "",
            " ".join(str(item) for item in state.next_actions[-5:]) if state is not None else "",
        )
        if item
    )
    effective_query = " ".join(item for item in (query.strip(), state_query) if item)
    registry_ranked: list[dict[str, Any]] = []
    if include_registry_skills:
        for skill, catalog_score, reasons in active_registry.search(
            effective_query,
            max_results=max(max_results * 4, 20),
        ):
            summary = _summarize_registry_skill(skill, state)
            registry_ranked.append(
                {
                    **summary,
                    "score": int(summary.get("score", 0) or 0) + catalog_score,
                    "recommendation_reasons": list(reasons),
                }
            )

    skills = load_skill_memory(
        skills_root=skills_root,
        state=state,
        max_skills=1000,
        include_registry_skills=False,
    )
    query_terms = {term for term in query.lower().replace("/", " ").replace("-", " ").split() if term}
    phase_terms = set()
    if state is not None:
        phase_terms = {
            str(state.phase).lower(),
            str(state.intent.mode).lower(),
            str(state.intent.target_input_type).lower(),
        }
        phase_terms.update(str(item).lower() for item in state.next_actions[-5:])
    ranked: list[dict[str, Any]] = list(registry_ranked)
    for skill in skills:
        text = json.dumps(skill, ensure_ascii=False).lower()
        score = int(skill.get("score", 0) or 0)
        reasons: list[str] = []
        if query_terms:
            for term in query_terms:
                if term in text:
                    score += 6
                    reasons.append(f"query:{term}")
        if phase_terms:
            for term in phase_terms:
                if term and term in text:
                    score += 2
                    reasons.append(f"phase:{term}")
        if skill.get("tool_sequence"):
            score += min(len(skill.get("tool_sequence") or []), 10)
            reasons.append("has_tool_sequence")
        ranked.append(
            {
                "name": skill.get("name", ""),
                "path": skill.get("path", ""),
                "score": score,
                "mode": skill.get("mode", ""),
                "source_kind": skill.get("source_kind", ""),
                "source_run_id": skill.get("source_run_id", ""),
                "success_levels": skill.get("success_levels", {}),
                "requires": skill.get("requires", {}),
                "tool_sequence": skill.get("tool_sequence", [])[:8],
                "safety": skill.get("safety", [])[:6],
                "summary": _skill_summary_preview(skill),
                "guidance_preview": skill.get("guidance_preview", "")[:600],
                "recommendation_reasons": reasons[:8],
            }
        )
    ranked.sort(key=lambda item: item.get("score", 0), reverse=True)
    return _dedupe_loaded_skills(ranked)[: max(1, max_results)]


def suggest_skills(
    *,
    query: str = "",
    findings: list[str] | None = None,
    state: RunState | None = None,
    max_results: int = 5,
    registry: SkillRegistry | None = None,
) -> list[dict[str, Any]]:
    """Recommend Skills from current findings without loading their bodies."""

    effective_query = " ".join(item.strip() for item in (query, *(findings or ())) if item and item.strip())
    return search_skills(
        query=effective_query,
        state=state,
        max_results=max_results,
        include_registry_skills=True,
        registry=registry,
    )


def chain_skills(
    *,
    names: list[str] | None = None,
    query: str = "",
    max_results: int = 8,
    registry: SkillRegistry | None = None,
) -> list[dict[str, Any]]:
    """Return metadata-related Skills that may form a useful testing chain."""

    active_registry = registry or SkillRegistry()
    return [
        {
            **_summarize_registry_skill(skill, None),
            "score": score,
            "recommendation_reasons": list(reasons),
        }
        for skill, score, reasons in active_registry.related(
            tuple(names or ()),
            query=query,
            max_results=max_results,
        )
    ]


def load_skill_by_name(
    *,
    name: str,
    skills_root: str | Path = DEFAULT_SKILLS_ROOT,
    state: RunState | None = None,
    max_chars: int = 6000,
    include_registry_skills: bool = False,
    registry: SkillRegistry | None = None,
) -> dict[str, Any]:
    """Load one skill package in a compact form suitable for LLM context."""

    if include_registry_skills:
        active_registry = registry or SkillRegistry()
        skill = active_registry.get_skill(name)
        summary = _summarize_registry_skill(skill, state)
        return {
            **summary,
            "kind": "agent_loaded_skill_v2",
            "manifest": skill.model_dump(mode="json"),
            "resources": list(active_registry.list_resources(skill.name)),
            **_loaded_body_payload(
                skill.body,
                resource_uri=f"netsec://skills/{skill.name}",
                max_chars=max_chars,
            ),
        }

    root = Path(skills_root)
    candidates = _candidate_skill_dirs(root, name)
    for path in candidates:
        manifest_path = path / "skill.json"
        markdown_path = path / "SKILL.md"
        if not manifest_path.exists():
            continue
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        summary = _summarize_skill(path, manifest, markdown_path, state)
        markdown = ""
        if markdown_path.exists():
            markdown = markdown_path.read_text(encoding="utf-8")
        return {
            **summary,
            "kind": "agent_loaded_skill_v1",
            "manifest": manifest,
            **_loaded_body_payload(
                markdown,
                resource_uri=f"netsec://skills/{name}",
                max_chars=max_chars,
            ),
        }
    raise FileNotFoundError(f"Skill not found: {name}")


def _loaded_body_payload(
    body: str,
    *,
    resource_uri: str,
    max_chars: int,
) -> dict[str, Any]:
    """What the model gets of a Skill body, with the part it did **not** get named.

    A silent cut is a reading that lies.  Measured 2026-09-20 on ``wstg-inpv-05``: SKILL.md is
    17,238 characters, ``guidance`` carried 6,000 of them, and the payload said "SKILL.md is
    loaded now" -- so a model that followed the procedure had no way to know a third of it was
    missing, and no pointer to the rest (the control plane *does* resolve
    ``netsec://skills/<name>`` to the real file, so the pointer works).  The first N characters
    are unchanged; what is added is the counts, the flag, and the way to the remainder.
    """

    text = str(body or "")
    budget = max(0, int(max_chars))
    kept = text[:budget]
    truncated = len(kept) < len(text)
    payload: dict[str, Any] = {
        "guidance": kept,
        "body_chars": len(text),
        "guidance_chars": len(kept),
        "truncated": truncated,
        "resource_uri": resource_uri,
    }
    if truncated:
        payload["resource_loading"] = (
            f"SKILL.md is {len(text)} characters; the guidance above is its first {len(kept)}. "
            f"Read the rest with resource_read({resource_uri}) before acting on a step you have "
            "not seen. Referenced package files load on demand with "
            "resource_read(netsec://skills/<name>/<relative-path>)."
        )
    else:
        payload["resource_loading"] = (
            "SKILL.md is loaded in full. Read referenced package files on demand with "
            "resource_read(netsec://skills/<name>/<relative-path>)."
        )
    return payload


def _candidate_skill_dirs(root: Path, name: str) -> list[Path]:
    if not root.exists():
        return []
    normalized = _normalize_skill_name(name)
    candidates: list[Path] = []
    direct = root / name
    if direct.exists():
        candidates.append(direct)
    for path in sorted(root.iterdir()):
        if not path.is_dir():
            continue
        if _normalize_skill_name(path.name) == normalized:
            candidates.append(path)
            continue
        manifest_path = path / "skill.json"
        if not manifest_path.exists():
            continue
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        manifest_name = str(manifest.get("name") or "")
        if _normalize_skill_name(manifest_name) == normalized:
            candidates.append(path)
    seen = set()
    unique = []
    for path in candidates:
        key = str(path.resolve())
        if key in seen:
            continue
        seen.add(key)
        unique.append(path)
    return unique


def closest_skill_names(
    query: str,
    *,
    registry: SkillRegistry | None = None,
    limit: int = 3,
) -> tuple[str, ...]:
    """The nearest Skill names when a search found nothing (C14).

    A miss has to be actionable: "no match" without a neighbour leaves the model unable
    to tell an empty library from a badly worded query, and the next action becomes a
    guess.  The registry scores by field class (name > declared applicability >
    metadata > tools/tags > prose), so the neighbours it names are the ones that came
    closest to the request rather than the first alphabetically.
    """

    active = registry or SkillRegistry()
    try:
        return tuple(active.closest(query, limit=limit) or ())
    except Exception:  # noqa: BLE001 - a hint must never break the tool call itself
        return tuple()


def _normalize_skill_name(value: str) -> str:
    return "".join(ch.lower() for ch in value if ch.isalnum())


def _summarize_skill(
    path: Path,
    manifest: dict[str, Any],
    markdown_path: Path,
    state: RunState | None,
) -> dict[str, Any]:
    tool_sequence = manifest.get("tool_sequence") if isinstance(manifest.get("tool_sequence"), list) else []
    success = manifest.get("success_levels") if isinstance(manifest.get("success_levels"), dict) else {}
    score = 0
    if state is not None:
        if manifest.get("mode") == state.intent.mode:
            score += 8
        observed_tools = {str(item.get("tool_id") or "") for item in tool_sequence if isinstance(item, dict)}
        recent_tools = {observation.tool_id for observation in state.observations[-8:]}
        score += len(observed_tools & recent_tools) * 4
        open_ports = {service.port for service in state.services if service.state == "open"}
        if open_ports and any(str(port) in str(manifest).lower() for port in open_ports):
            score += 6
    score += sum(1 for value in success.values() if value)

    markdown_preview = ""
    if markdown_path.exists():
        markdown_preview = " ".join(markdown_path.read_text(encoding="utf-8").split())[:1200]

    return {
        "kind": "agent_skill_memory_v1",
        "name": str(manifest.get("name") or path.name),
        "path": str(path),
        "score": score,
        "source_kind": "run_skill_memory",
        "mode": str(manifest.get("mode") or ""),
        "planner": str(manifest.get("planner") or ""),
        "source_run_id": str(manifest.get("source_run_id") or ""),
        "success_levels": success,
        "tool_sequence": tool_sequence[:12],
        "safety": list(manifest.get("safety") or [])[:8],
        "requires": manifest.get("requires") if isinstance(manifest.get("requires"), dict) else {},
        "guidance_preview": markdown_preview,
    }


def _load_registry_skills(*, state: RunState | None, registry: SkillRegistry | None = None) -> list[dict[str, Any]]:
    active_registry = registry or SkillRegistry()
    loaded: list[dict[str, Any]] = []
    for skill in active_registry.list_skills(statuses=(SkillStatus.APPROVED,)):
        loaded.append(_summarize_registry_skill(skill, state))
    return loaded


def _candidate_registry_skills(name: str, *, registry: SkillRegistry | None = None) -> list[NetSecSkill]:
    active_registry = registry or SkillRegistry()
    normalized = _normalize_skill_name(name)
    matches: list[NetSecSkill] = []
    for skill in active_registry.list_skills(statuses=tuple(SkillStatus)):
        if _normalize_skill_name(skill.name) == normalized:
            matches.append(skill)
    seen: set[tuple[str, str, str]] = set()
    unique: list[NetSecSkill] = []
    for skill in matches:
        key = (skill.name, skill.version, skill.status.value)
        if key in seen:
            continue
        seen.add(key)
        unique.append(skill)
    return unique


def _summarize_registry_skill(skill: NetSecSkill, state: RunState | None) -> dict[str, Any]:
    score = 0
    if state is not None:
        score += _score_registry_skill(skill, state)
    score += len(skill.evidence_requirements)
    if skill.review.sanitized:
        score += 3
    summary = " ".join(part for part in (skill.title or skill.name, skill.summary) if part)
    return {
        "kind": "agent_skill_catalog_entry_v2",
        "name": skill.name,
        "path": skill.path or "",
        "score": score,
        "source_kind": "approved_skill_registry",
        "mode": str(skill.risk.value or ""),
        "planner": "registry",
        "source_run_id": skill.source_run_id or "",
        "success_levels": {"approved": skill.status is SkillStatus.APPROVED},
        "tool_sequence": [],
        "safety": [str(item) for item in skill.evidence_requirements][:8],
        "requires": {
            "review_sanitized": skill.review.sanitized,
            "reviewed_by": skill.review.reviewed_by or "",
            "reviewed_at": skill.review.reviewed_at.isoformat() if skill.review.reviewed_at else "",
        },
        "summary": summary,
        "description": skill.summary,
        "guidance_preview": "",
        "applies_to": skill.applies_to.model_dump(mode="json"),
        "risk": skill.risk.value,
        "version": skill.version,
        "status": skill.status.value,
        "skill_kind": skill.kind.value,
        "allowed_tools": list(skill.allowed_tools),
        "enabled": True,
    }


def _score_registry_skill(skill: NetSecSkill, state: RunState) -> int:
    score = 0
    phase = str(state.phase).lower()
    mode = str(state.intent.mode).lower()
    text = " ".join(part for part in (skill.name, skill.title or "", skill.summary, *skill.tags) if part).lower()
    if phase and phase in text:
        score += 2
    if mode and mode in text:
        score += 2
    if mode and mode == str(skill.risk.value).lower():
        score += 2
    if state.services:
        open_services = {service.service.lower() for service in state.services if service.state == "open" and service.service}
        if open_services and set(skill.applies_to.services) & open_services:
            score += 5
    if state.hypotheses:
        hyp_services = {hypothesis.service.lower() for hypothesis in state.hypotheses if hypothesis.service}
        if hyp_services and set(skill.applies_to.services) & hyp_services:
            score += 4
        hyp_cves = {hypothesis.cve.lower() for hypothesis in state.hypotheses if hypothesis.cve}
        if hyp_cves and any(cve in " ".join(skill.evidence_requirements).lower() or cve in skill.summary.lower() for cve in hyp_cves):
            score += 4
    if state.selected_target:
        target_text = state.selected_target.lower()
        if target_text in skill.summary.lower() or target_text in (skill.title or "").lower():
            score += 2
    return score


def _dedupe_loaded_skills(skills: list[dict[str, Any]]) -> list[dict[str, Any]]:
    deduped: list[dict[str, Any]] = []
    seen: set[str] = set()
    for skill in sorted(
        skills,
        key=lambda item: (
            int(item.get("score", 0) or 0),
            1 if str(item.get("source_kind") or "") == "approved_skill_registry" else 0,
            str(item.get("name") or ""),
            str(item.get("path") or ""),
        ),
        reverse=True,
    ):
        key = str(skill.get("name") or "").strip().lower()
        if not key or key in seen:
            continue
        seen.add(key)
        deduped.append(skill)
    return deduped


def _skill_summary_preview(skill: dict[str, Any]) -> str:
    success = skill.get("success_levels") if isinstance(skill.get("success_levels"), dict) else {}
    bits = [
        str(skill.get("mode") or ""),
        str(skill.get("planner") or ""),
        f"L1={bool(success.get('l1_discovery', False))}",
        f"L2={bool(success.get('l2_hypothesis', False))}",
        f"L3={bool(success.get('l3_validation', False))}",
    ]
    return " | ".join(bit for bit in bits if bit)
