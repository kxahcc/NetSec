from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agent.core.run_state import RunState


DEFAULT_SKILLS_ROOT = "artifacts/skills"


def load_skill_memory(
    *,
    skills_root: str | Path = DEFAULT_SKILLS_ROOT,
    names: list[str] | None = None,
    state: RunState | None = None,
    max_skills: int = 3,
) -> list[dict[str, Any]]:
    root = Path(skills_root)
    if not root.exists():
        return []

    skill_dirs = []
    if names:
        skill_dirs = [root / name for name in names]
    else:
        skill_dirs = [path for path in sorted(root.iterdir()) if path.is_dir()]

    loaded = []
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

    loaded.sort(key=lambda item: item.get("score", 0), reverse=True)
    return loaded[:max_skills]


def search_skills(
    *,
    query: str = "",
    skills_root: str | Path = DEFAULT_SKILLS_ROOT,
    state: RunState | None = None,
    max_results: int = 5,
) -> list[dict[str, Any]]:
    """Return ranked skill summaries for model-visible skill_search calls."""

    skills = load_skill_memory(skills_root=skills_root, state=state, max_skills=100)
    query_terms = {term for term in query.lower().replace("/", " ").replace("-", " ").split() if term}
    phase_terms = set()
    if state is not None:
        phase_terms = {
            str(state.phase).lower(),
            str(state.intent.mode).lower(),
            str(state.intent.target_input_type).lower(),
        }
        phase_terms.update(str(item).lower() for item in state.next_actions[-5:])
    ranked: list[dict[str, Any]] = []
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
    return ranked[: max(1, max_results)]


def load_skill_by_name(
    *,
    name: str,
    skills_root: str | Path = DEFAULT_SKILLS_ROOT,
    state: RunState | None = None,
    max_chars: int = 6000,
) -> dict[str, Any]:
    """Load one skill package in a compact form suitable for LLM context."""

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
            "guidance": markdown[:max_chars],
        }
    raise FileNotFoundError(f"Skill not found: {name}")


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
        "mode": str(manifest.get("mode") or ""),
        "planner": str(manifest.get("planner") or ""),
        "source_run_id": str(manifest.get("source_run_id") or ""),
        "success_levels": success,
        "tool_sequence": tool_sequence[:12],
        "safety": list(manifest.get("safety") or [])[:8],
        "requires": manifest.get("requires") if isinstance(manifest.get("requires"), dict) else {},
        "guidance_preview": markdown_preview,
    }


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
