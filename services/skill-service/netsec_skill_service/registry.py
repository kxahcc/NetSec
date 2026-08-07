from __future__ import annotations

import json
import mimetypes
import os
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .learning import SkillLearningStore
from .models import NetSecSkill, SkillKind, SkillRecommendation, SkillRecommendationContext, SkillStatus


_PHASE_FALLBACK_SKILLS: dict[str, tuple[str, ...]] = {
    "web": (
        "web-request-crafting",
        "waf-challenge-bypass",
        "attack-ssrf",
        "attack-ssti",
        "attack-xxe",
        "attack-cors",
        "credential-leak-search",
        "insecure-defaults",
        "file-upload-validation",
    ),
    "host": (
        "attack-race-condition",
        "attack-prototype-pollution",
        "attack-jwt",
        "attack-open-redirect",
        "attack-graphql",
    ),
    "general": (
        "web-request-crafting",
        "waf-challenge-bypass",
        "credential-leak-search",
        "insecure-defaults",
        "variant-analysis",
    ),
}


def _phase_fallback_skill_names(phase: str) -> tuple[str, ...]:
    normalized = str(phase or "").strip().lower()
    if "web" in normalized or "surface" in normalized or "validation" in normalized:
        return _PHASE_FALLBACK_SKILLS["web"]
    if "host" in normalized or "pentest" in normalized or "rce" in normalized:
        return _PHASE_FALLBACK_SKILLS["host"]
    return _PHASE_FALLBACK_SKILLS["general"]


STANDARD_SKILL_NAME_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")
LOADABLE_SKILL_RESOURCE_SUFFIXES = frozenset(
    {".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".csv", ".xml", ".html", ".py", ".sh", ".ps1", ".js", ".ts"}
)
SKILL_RESOURCE_MAX_BYTES = 2 * 1024 * 1024
SKILL_RESOURCE_MAX_FILES = 256
SKILL_RESOURCE_IGNORED_PARTS = frozenset({".git", "__pycache__", "node_modules"})
SKILL_INDEX_FILENAME = ".netsec-skill-index.json"
UPSTREAM_INDEX_FILENAME = "UPSTREAM_INDEX.json"
SKILL_INDEX_SCHEMA_VERSION = "netsec.skill_index/1"


@dataclass(frozen=True)
class _CachedSkillMetadata:
    mtime_ns: int
    size: int
    skill: NetSecSkill


@dataclass(frozen=True)
class _CachedSkillIndex:
    mtime_ns: int
    size: int
    skills: tuple[NetSecSkill, ...]


class SkillAvailabilityStore:
    """Small persisted overlay for global Skill visibility.

    Publication state and Agent visibility are different concerns. A local
    plugin can remain published on disk while the operator hides it from every
    Agent catalog, and re-enabling it must not rewrite a downloaded SKILL.md.
    """

    def __init__(self, path: str | Path = "runtime/config/skill-availability.json") -> None:
        self.path = Path(path)
        self._lock = threading.RLock()

    def is_enabled(self, skill_name: str) -> bool:
        return skill_name.strip().lower() not in self.disabled_names()

    def disabled_names(self) -> frozenset[str]:
        with self._lock:
            payload = self._read()
        return frozenset(str(item).strip().lower() for item in payload.get("disabled_skills", ()) if str(item).strip())

    def set_enabled(self, skill_name: str, enabled: bool) -> None:
        normalized = skill_name.strip().lower()
        if not normalized:
            raise ValueError("skill name is required")
        with self._lock:
            payload = self._read()
            disabled = {str(item).strip().lower() for item in payload.get("disabled_skills", ()) if str(item).strip()}
            if enabled:
                disabled.discard(normalized)
            else:
                disabled.add(normalized)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            next_payload = {
                "schema_version": "netsec.skill_availability/1",
                "disabled_skills": sorted(disabled),
            }
            temporary = self.path.with_suffix(f"{self.path.suffix}.tmp")
            temporary.write_text(json.dumps(next_payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            os.replace(temporary, self.path)

    def _read(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"schema_version": "netsec.skill_availability/1", "disabled_skills": []}
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {"schema_version": "netsec.skill_availability/1", "disabled_skills": []}
        return payload if isinstance(payload, dict) else {"disabled_skills": []}


class SkillRegistry:
    def __init__(
        self,
        root: str | Path | None = None,
        *,
        extra_roots: tuple[str | Path, ...] = (),
        learning_store: SkillLearningStore | None = None,
        availability_store: SkillAvailabilityStore | None = None,
        plugin_root: str | Path | None = None,
        minimum_learning_samples: int = 3,
    ) -> None:
        if root is None:
            roots = (default_runtime_approved_skills_root(), default_skills_root(), *tuple(Path(item) for item in extra_roots))
        else:
            roots = (Path(root), *tuple(Path(item) for item in extra_roots))
        self.roots = tuple(dict.fromkeys(roots))
        self.root = self.roots[0]
        self.learning_store = learning_store
        self.availability_store = availability_store or SkillAvailabilityStore()
        self.plugin_root = Path(plugin_root) if plugin_root is not None else (Path(root) if root is not None else default_skills_root())
        # The checked-in ``skills/`` directory is the operator's plugin
        # directory. A package copied there must not gain the stronger
        # "distilled experience" meaning from upstream frontmatter. Experience
        # is reserved for runs distilled and published by this system.
        self._enforce_plugin_directory_kind = root is None or plugin_root is not None
        self.minimum_learning_samples = max(1, minimum_learning_samples)
        self._catalog_lock = threading.RLock()
        self._metadata_cache: dict[str, _CachedSkillMetadata] = {}
        self._index_cache: dict[str, _CachedSkillIndex] = {}

    def bind_learning_store(self, learning_store: SkillLearningStore) -> None:
        """Attach the observed-outcome store used for cross-run ranking.

        Binding is explicit so injected registries and the application
        lifecycle share one append-only signal store instead of silently
        reading a different runtime directory.
        """

        self.learning_store = learning_store

    def list_skills(
        self,
        *,
        statuses: tuple[SkillStatus, ...] = (SkillStatus.APPROVED,),
        include_disabled: bool = False,
    ) -> tuple[NetSecSkill, ...]:
        loaded: list[NetSecSkill] = []
        seen: set[tuple[str, str]] = set()
        for root in self.roots:
            if not root.exists():
                continue
            for skill in self._catalog_skills(root):
                if self._enforce_plugin_directory_kind and skill.path and _is_within(Path(skill.path), self.plugin_root):
                    skill = skill.model_copy(update={"kind": SkillKind.PLUGIN})
                key = (skill.name, skill.version)
                if (
                    skill.status in statuses
                    and key not in seen
                    and (include_disabled or self.availability_store.is_enabled(skill.name))
                ):
                    loaded.append(skill)
                    seen.add(key)
        return tuple(sorted(loaded, key=lambda item: (item.name, item.version)))

    def get_skill(self, name: str, *, include_disabled: bool = False) -> NetSecSkill:
        normalized = name.strip().lower()
        matches = [
            skill
            for skill in self.list_skills(statuses=(SkillStatus.APPROVED,), include_disabled=include_disabled)
            if skill.name == normalized
        ]
        if not matches:
            raise FileNotFoundError(f"Skill not found: {name}")
        return _load_skill_body(matches[-1])

    def search(
        self,
        query: str,
        *,
        max_results: int = 10,
        include_disabled: bool = False,
        include_experience: bool = False,
    ) -> tuple[tuple[NetSecSkill, int, tuple[str, ...]], ...]:
        """Search lightweight catalog metadata without reading Skill bodies."""

        normalized_query = " ".join(query.strip().lower().split())
        query_terms = tuple(dict.fromkeys(_search_terms(normalized_query)))
        ranked: list[tuple[NetSecSkill, int, tuple[str, ...]]] = []
        for skill in self.list_skills(include_disabled=include_disabled):
            if skill.kind is SkillKind.EXPERIENCE and not include_experience:
                continue
            document = _skill_search_document(skill)
            score = 0
            reasons: list[str] = []
            if normalized_query and normalized_query in document:
                score += 20
                reasons.append("phrase")
            normalized_name = skill.name.replace("-", " ").replace("_", " ")
            for term in query_terms:
                if term in normalized_name:
                    score += 10
                    reasons.append(f"name:{term}")
                elif term in document:
                    score += 4
                    reasons.append(f"metadata:{term}")
            if skill.review.sanitized:
                score += 1
            if not normalized_query or score > 1:
                ranked.append((skill, score, tuple(dict.fromkeys(reasons))))
        ranked.sort(key=lambda item: (-item[1], item[0].name, item[0].version))
        return tuple(ranked[: max(1, min(max_results, 100))])

    def related(
        self,
        names: tuple[str, ...],
        *,
        query: str = "",
        max_results: int = 8,
    ) -> tuple[tuple[NetSecSkill, int, tuple[str, ...]], ...]:
        """Find metadata-related Skills for a candidate attack or validation chain."""

        seeds: list[NetSecSkill] = []
        for name in names:
            try:
                seeds.append(self.get_skill(name))
            except FileNotFoundError:
                continue
        seed_terms: list[str] = list(_search_terms(query))
        seed_names = {skill.name for skill in seeds}
        for skill in seeds:
            seed_terms.extend(_search_terms(_skill_search_document(skill)))
        weighted_terms = tuple(dict.fromkeys(term for term in seed_terms if len(term) >= 3))[:80]
        ranked: list[tuple[NetSecSkill, int, tuple[str, ...]]] = []
        for skill in self.list_skills():
            if skill.kind is SkillKind.EXPERIENCE:
                continue
            if skill.name in seed_names:
                continue
            document = _skill_search_document(skill)
            overlaps = tuple(term for term in weighted_terms if term in document)
            if not overlaps:
                continue
            score = min(len(overlaps), 20) * 2
            same_category = _metadata_values(skill, "category") & set().union(
                *(_metadata_values(seed, "category") for seed in seeds)
            ) if seeds else set()
            same_cwe = _metadata_values(skill, "cwe_ids") & set().union(
                *(_metadata_values(seed, "cwe_ids") for seed in seeds)
            ) if seeds else set()
            reasons = [f"term:{term}" for term in overlaps[:6]]
            if same_category:
                score += 8
                reasons.append(f"category:{sorted(same_category)[0]}")
            if same_cwe:
                score += 10
                reasons.append(f"cwe:{sorted(same_cwe)[0]}")
            ranked.append((skill, score, tuple(reasons)))
        ranked.sort(key=lambda item: (-item[1], item[0].name, item[0].version))
        return tuple(ranked[: max(1, min(max_results, 50))])

    def _catalog_skills(self, root: Path) -> tuple[NetSecSkill, ...]:
        upstream_meta: dict[str, dict[str, Any]] = {}
        loaded: list[NetSecSkill] = []
        for current_dir, dir_names, file_names in os.walk(root):
            current = Path(current_dir)
            dir_names[:] = sorted(
                name
                for name in dir_names
                if not name.startswith(".") and name not in SKILL_RESOURCE_IGNORED_PARTS
            )
            if SKILL_INDEX_FILENAME in file_names:
                loaded.extend(self._load_skill_index(current / SKILL_INDEX_FILENAME))
                dir_names[:] = []
                continue
            if UPSTREAM_INDEX_FILENAME in file_names:
                upstream_meta.update(_load_upstream_skill_index_meta(current / UPSTREAM_INDEX_FILENAME))
            if "SKILL.md" not in file_names:
                continue
            skill_path = current / "SKILL.md"
            try:
                skill = self._load_skill_metadata(skill_path)
            except (OSError, ValueError, TypeError, yaml.YAMLError):
                continue
            upstream = upstream_meta.get(skill.name)
            if upstream:
                metadata = dict(skill.metadata)
                metadata["upstream"] = "cyberstrike"
                metadata["verified"] = upstream.get("verified") or ""
                skill = skill.model_copy(
                    update={
                        "metadata": metadata,
                        "review": skill.review.model_copy(
                            update={
                                "sanitized": True,
                                "reviewed_by": "cyberstrike-upstream",
                                "notes": "Imported from the cyberstrike UPSTREAM_INDEX.json index.",
                            }
                        ),
                    }
                )
            loaded.append(skill)
        return tuple(loaded)

    def _load_skill_metadata(self, skill_path: Path) -> NetSecSkill:
        stat = skill_path.stat()
        cache_key = str(skill_path.resolve())
        with self._catalog_lock:
            cached = self._metadata_cache.get(cache_key)
            if cached and cached.mtime_ns == stat.st_mtime_ns and cached.size == stat.st_size:
                return cached.skill
        skill = load_skill_metadata(skill_path)
        with self._catalog_lock:
            self._metadata_cache[cache_key] = _CachedSkillMetadata(stat.st_mtime_ns, stat.st_size, skill)
        return skill

    def _load_skill_index(self, index_path: Path) -> tuple[NetSecSkill, ...]:
        stat = index_path.stat()
        cache_key = str(index_path.resolve())
        with self._catalog_lock:
            cached = self._index_cache.get(cache_key)
            if cached and cached.mtime_ns == stat.st_mtime_ns and cached.size == stat.st_size:
                return cached.skills
        payload = json.loads(index_path.read_text(encoding="utf-8"))
        if not isinstance(payload, dict) or payload.get("schema_version") != SKILL_INDEX_SCHEMA_VERSION:
            raise ValueError(f"Unsupported Skill index: {index_path}")
        indexed: list[NetSecSkill] = []
        index_root = index_path.parent.resolve()
        for item in payload.get("skills", ()):
            if not isinstance(item, dict):
                continue
            relative_path = Path(str(item.get("path") or ""))
            if relative_path.is_absolute() or any(part in {"", ".", ".."} for part in relative_path.parts):
                continue
            skill_path = (index_root / relative_path).resolve()
            if not skill_path.is_relative_to(index_root) or skill_path.name != "SKILL.md" or not skill_path.is_file():
                continue
            metadata = item.get("metadata")
            if not isinstance(metadata, dict):
                continue
            try:
                indexed.append(NetSecSkill.model_validate({**metadata, "path": str(skill_path), "body": ""}))
            except (ValueError, TypeError):
                continue
        result = tuple(indexed)
        with self._catalog_lock:
            self._index_cache[cache_key] = _CachedSkillIndex(stat.st_mtime_ns, stat.st_size, result)
        return result

    def is_enabled(self, name: str) -> bool:
        return self.availability_store.is_enabled(name)

    def set_enabled(self, name: str, enabled: bool) -> NetSecSkill:
        skill = self.get_skill(name, include_disabled=True)
        self.availability_store.set_enabled(skill.name, enabled)
        return skill

    def create_plugin(
        self,
        *,
        name: str,
        description: str,
        body: str,
        replace_existing: bool = False,
    ) -> tuple[NetSecSkill, Path]:
        """Create a conventional local Agent Skill under the configured plugin root."""

        normalized_name = name.strip().lower()
        if not STANDARD_SKILL_NAME_PATTERN.fullmatch(normalized_name):
            raise ValueError("Skill name must use lowercase letters, digits, and hyphens, with at most 64 characters")
        payload: dict[str, Any] = {
            "name": normalized_name,
            "description": description.strip(),
        }
        markdown = f"---\n{yaml.safe_dump(payload, sort_keys=False, allow_unicode=True).strip()}\n---\n{body.strip()}\n"
        skill = load_skill_markdown(markdown)
        path = self.plugin_root / skill.name / "SKILL.md"
        if path.exists() and not replace_existing:
            raise FileExistsError(f"Skill already exists: {skill.name}")
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(".md.tmp")
        temporary.write_text(markdown, encoding="utf-8")
        os.replace(temporary, path)
        return load_skill_file(path), path

    def list_resources(self, name: str) -> tuple[dict[str, Any], ...]:
        skill = self.get_skill(name, include_disabled=True)
        root = _skill_package_root(skill)
        resources: list[dict[str, Any]] = []
        for path in sorted(root.rglob("*")):
            if len(resources) >= SKILL_RESOURCE_MAX_FILES:
                break
            if not path.is_file() or path.name == "SKILL.md":
                continue
            relative = path.relative_to(root)
            if any(part.startswith(".") or part in SKILL_RESOURCE_IGNORED_PARTS for part in relative.parts):
                continue
            try:
                byte_count = path.stat().st_size
            except OSError:
                continue
            suffix = path.suffix.lower()
            loadable = suffix in LOADABLE_SKILL_RESOURCE_SUFFIXES and byte_count <= SKILL_RESOURCE_MAX_BYTES
            resources.append(
                {
                    "path": relative.as_posix(),
                    "kind": _skill_resource_kind(relative),
                    "mime_type": mimetypes.guess_type(path.name)[0] or "application/octet-stream",
                    "byte_count": byte_count,
                    "loadable": loadable,
                }
            )
        return tuple(resources)

    def resolve_resource(self, name: str, resource_path: str = "SKILL.md", *, allow_disabled: bool = False) -> Path:
        skill = self.get_skill(name, include_disabled=allow_disabled)
        root = _skill_package_root(skill)
        normalized = resource_path.strip().replace("\\", "/") or "SKILL.md"
        relative = Path(normalized)
        if relative.is_absolute() or any(part in {"", ".", ".."} for part in relative.parts):
            raise ValueError("Skill resource path must be a package-relative path")
        resolved = (root / relative).resolve()
        if not resolved.is_relative_to(root.resolve()) or not resolved.is_file():
            raise FileNotFoundError(f"Skill resource not found: {name}/{normalized}")
        if resolved.name != "SKILL.md":
            try:
                byte_count = resolved.stat().st_size
            except OSError as exc:
                raise FileNotFoundError(f"Skill resource not readable: {name}/{normalized}") from exc
            if resolved.suffix.lower() not in LOADABLE_SKILL_RESOURCE_SUFFIXES or byte_count > SKILL_RESOURCE_MAX_BYTES:
                raise ValueError(f"Skill resource is not text-loadable: {name}/{normalized}")
        return resolved

    def read_resource(
        self,
        name: str,
        resource_path: str,
        *,
        max_chars: int = 120000,
        allow_disabled: bool = False,
    ) -> tuple[dict[str, Any], str]:
        path = self.resolve_resource(name, resource_path, allow_disabled=allow_disabled)
        root = _skill_package_root(self.get_skill(name, include_disabled=allow_disabled))
        content = path.read_text(encoding="utf-8", errors="replace")
        clipped = content[: max(1, max_chars)]
        relative = path.relative_to(root)
        return (
            {
                "path": relative.as_posix(),
                "kind": "skill" if path.name == "SKILL.md" else _skill_resource_kind(relative),
                "mime_type": mimetypes.guess_type(path.name)[0] or "text/plain",
                "byte_count": path.stat().st_size,
                "loadable": True,
                "truncated": len(clipped) < len(content),
            },
            clipped,
        )

    def recommend(self, context: SkillRecommendationContext) -> tuple[SkillRecommendation, ...]:
        recommendations: list[SkillRecommendation] = []
        for skill in self.list_skills(statuses=(SkillStatus.APPROVED,)):
            if skill.kind is SkillKind.EXPERIENCE:
                continue
            score, reasons = _score_skill(skill, context)
            if score > 0:
                summary = self.learning_store.summarize(skill.name, skill.version) if self.learning_store else None
                ranking_score, learning_reasons = _learning_adjusted_score(
                    score,
                    summary,
                    minimum_samples=self.minimum_learning_samples,
                )
                recommendations.append(
                    SkillRecommendation(
                        skill=skill,
                        score=score,
                        ranking_score=ranking_score,
                        reasons=tuple((*reasons, *learning_reasons)),
                        learning_sample_count=summary.run_count if summary else 0,
                        learning_success_rate=summary.success_rate if summary else 0.0,
                        learning_evidence_acceptance_rate=summary.evidence_acceptance_rate if summary else 0.0,
                        learning_failure_categories=summary.failure_categories if summary else {},
                    )
                )
        recommendations = _select_best_version_per_skill(recommendations)
        if not recommendations:
            # Fresh targets often have no technology/finding overlap yet (e.g.
            # Stage 1 before candidate findings exist). Never starve the agent:
            # fall back to a phase-appropriate baseline set of curated skills.
            fallback_names = _phase_fallback_skill_names(context.phase)
            existing = {skill.name for skill in self.list_skills(statuses=(SkillStatus.APPROVED,))}
            for name in fallback_names:
                if name not in existing:
                    continue
                try:
                    skill = self.get_skill(name)
                except FileNotFoundError:
                    continue
                if skill.kind is SkillKind.EXPERIENCE:
                    continue
                recommendations.append(
                    SkillRecommendation(
                        skill=skill,
                        score=1,
                        ranking_score=1.0,
                        reasons=(f"phase_fallback:{context.phase or 'general'}",),
                        learning_sample_count=0,
                        learning_success_rate=0.0,
                        learning_evidence_acceptance_rate=0.0,
                        learning_failure_categories={},
                    )
                )
        return tuple(
            sorted(recommendations, key=_recommendation_sort_key)[
                : context.max_results
            ]
        )


def default_skills_root() -> Path:
    return Path(__file__).resolve().parents[3] / "skills"


def default_runtime_approved_skills_root() -> Path:
    return Path("runtime/approved-skills")


def load_skill_file(path: str | Path) -> NetSecSkill:
    skill_path = Path(path)
    text = skill_path.read_text(encoding="utf-8")
    return load_skill_markdown(text, path=str(skill_path))


def load_skill_metadata(path: str | Path) -> NetSecSkill:
    """Load frontmatter only so catalog discovery never retains Skill bodies."""

    skill_path = Path(path)
    frontmatter_lines: list[str] = []
    with skill_path.open("r", encoding="utf-8-sig", errors="strict") as handle:
        if handle.readline().rstrip("\r\n") != "---":
            raise ValueError("Skill file must start with YAML frontmatter")
        for line in handle:
            if line.rstrip("\r\n") == "---":
                break
            frontmatter_lines.append(line)
        else:
            raise ValueError("Skill file frontmatter must end with ---")
    parsed = yaml.safe_load("".join(frontmatter_lines)) or {}
    if not isinstance(parsed, dict):
        raise ValueError("Skill frontmatter must be a YAML mapping")
    metadata = _normalize_frontmatter(parsed)
    metadata["body"] = ""
    metadata["path"] = str(skill_path)
    return NetSecSkill.model_validate(metadata)


def load_skill_markdown(text: str, *, path: str | None = None) -> NetSecSkill:
    frontmatter, body = _split_frontmatter(text)
    metadata = _normalize_frontmatter(frontmatter)
    metadata["body"] = body.strip()
    if path is not None:
        metadata["path"] = path
    return NetSecSkill.model_validate(metadata)


def _load_skill_body(skill: NetSecSkill) -> NetSecSkill:
    if not skill.path:
        return skill
    skill_path = Path(skill.path)
    text = skill_path.read_text(encoding="utf-8")
    _, body = _split_frontmatter(text)
    return skill.model_copy(update={"body": body.strip()})


def _split_frontmatter(text: str) -> tuple[dict[str, Any], str]:
    normalized = text.lstrip("\ufeff")
    if not normalized.startswith("---\n"):
        raise ValueError("Skill file must start with YAML frontmatter")
    _, remainder = normalized.split("---\n", 1)
    frontmatter_text, separator, body = remainder.partition("\n---")
    if not separator:
        raise ValueError("Skill file frontmatter must end with ---")
    parsed = yaml.safe_load(frontmatter_text) or {}
    if not isinstance(parsed, dict):
        raise ValueError("Skill frontmatter must be a YAML mapping")
    return parsed, body.lstrip("\r\n")


def _normalize_frontmatter(frontmatter: dict[str, Any]) -> dict[str, Any]:
    normalized = dict(frontmatter)
    common_skill = "schema_version" not in normalized
    if "description" in normalized and "summary" not in normalized:
        normalized["summary"] = normalized.pop("description")
    else:
        normalized.pop("description", None)
    if "allowed-tools" in normalized and "allowed_tools" not in normalized:
        normalized["allowed_tools"] = normalized.pop("allowed-tools")
    normalized.setdefault("schema_version", "v2.skill/1")
    normalized.setdefault("version", "1.0.0" if common_skill else "0.1.0")
    raw_tags = normalized.get("tags", ())
    normalized_tags = (
        {raw_tags.strip().lower()}
        if isinstance(raw_tags, str) and raw_tags.strip()
        else {str(item).strip().lower() for item in raw_tags if str(item).strip()}
        if isinstance(raw_tags, (list, tuple, set))
        else set()
    )
    inferred_experience = bool(normalized.get("source_run_id") or normalized.get("source_run")) or "distilled" in normalized_tags
    normalized.setdefault("kind", SkillKind.EXPERIENCE.value if inferred_experience else SkillKind.PLUGIN.value)
    normalized.setdefault("status", SkillStatus.APPROVED.value if common_skill else SkillStatus.DRAFT.value)
    normalized.setdefault("title", normalized.get("name"))
    normalized.setdefault("summary", normalized.get("title") or normalized.get("name") or "Local Agent Skill")
    normalized.setdefault("applies_to", {})
    normalized.setdefault("risk", "safe_mode")
    normalized.setdefault("evidence_requirements", ())
    normalized.setdefault("tags", ("local-plugin",) if common_skill else ())
    normalized.setdefault("upstream_refs", ())
    if "review" not in normalized:
        normalized["review"] = {
            "sanitized": bool(normalized.pop("sanitized", common_skill)),
            "reviewed_by": "local-skill-directory" if common_skill else None,
        }
    if "source_run" in normalized and "source_run_id" not in normalized:
        normalized["source_run_id"] = normalized.pop("source_run")
    known = set(NetSecSkill.model_fields)
    extension_metadata = dict(normalized.get("metadata") or {}) if isinstance(normalized.get("metadata"), dict) else {}
    for key in tuple(normalized):
        if key not in known:
            extension_metadata[key] = normalized.pop(key)
    normalized["metadata"] = extension_metadata
    return normalized


def _skill_package_root(skill: NetSecSkill) -> Path:
    if not skill.path:
        raise FileNotFoundError(f"Skill package path is unavailable: {skill.name}")
    path = Path(skill.path)
    if path.name != "SKILL.md" or not path.exists():
        raise FileNotFoundError(f"Skill package is unavailable: {skill.name}")
    return path.parent.resolve()


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
    except ValueError:
        return False
    return True


def _skill_resource_kind(path: Path) -> str:
    first = path.parts[0].lower() if path.parts else ""
    if first in {"scripts", "references", "assets", "agents"}:
        return "agent_metadata" if first == "agents" else first.rstrip("s")
    return "reference" if path.suffix.lower() in {".md", ".txt"} else "file"


def _search_terms(value: str) -> tuple[str, ...]:
    return tuple(
        term
        for term in re.findall(r"[a-z0-9][a-z0-9_.:+/-]*", value.lower())
        if len(term) >= 2
    )


def _load_upstream_skill_index_meta(index_path: Path) -> dict[str, dict[str, Any]]:
    """Load the lightweight upstream index (cyberstrike UPSTREAM_INDEX.json).

    Each SKILL.md already carries the authoritative frontmatter; this index is
    used only to enrich scanned skills with upstream provenance (e.g. the
    ``verified`` marker). The directory scan itself remains the source of
    truth and supports skills nested at any depth.
    """

    try:
        payload = json.loads(index_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(payload, dict) or not isinstance(payload.get("skills"), list):
        return {}
    result: dict[str, dict[str, Any]] = {}
    for item in payload["skills"]:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip().lower()
        if not name:
            continue
        result[name] = {
            "verified": str(item.get("verified") or ""),
            "description": str(item.get("description") or ""),
            "tech_stack": list(item.get("tech_stack") or ()) if isinstance(item.get("tech_stack"), list) else [],
            "cwe_ids": list(item.get("cwe_ids") or ()) if isinstance(item.get("cwe_ids"), list) else [],
        }
    return result


def _metadata_values(skill: NetSecSkill, key: str) -> set[str]:
    value = skill.metadata.get(key)
    if value is None:
        return set()
    if isinstance(value, str):
        return {value.strip().lower()} if value.strip() else set()
    if isinstance(value, (list, tuple, set)):
        return {str(item).strip().lower() for item in value if str(item).strip()}
    return {str(value).strip().lower()} if str(value).strip() else set()


def _skill_search_document(skill: NetSecSkill) -> str:
    applies_to = skill.applies_to
    metadata_values: list[str] = []
    for key in (
        "category",
        "owasp_id",
        "cis_id",
        "tech_stack",
        "cwe_ids",
        "chains_with",
        "prerequisites",
        "original_name",
        "upstream_path",
    ):
        metadata_values.extend(sorted(_metadata_values(skill, key)))
    return " ".join(
        str(item).lower()
        for item in (
            skill.name,
            skill.title or "",
            skill.summary,
            *skill.tags,
            *skill.allowed_tools,
            *applies_to.technologies,
            *applies_to.services,
            *applies_to.vulnerability_families,
            *(value.value for value in applies_to.asset_types),
            *metadata_values,
        )
        if str(item).strip()
    )


def _score_skill(skill: NetSecSkill, context: SkillRecommendationContext) -> tuple[int, list[str]]:
    score = 0
    reasons: list[str] = []
    score += _score_overlap("technology", skill.applies_to.technologies, context.technologies, reasons, weight=4)
    score += _score_overlap("service", skill.applies_to.services, context.services, reasons, weight=5)
    score += _score_overlap(
        "vulnerability_family",
        skill.applies_to.vulnerability_families,
        context.vulnerability_families,
        reasons,
        weight=5,
    )
    if context.asset_type is not None and context.asset_type in skill.applies_to.asset_types:
        score += 3
        reasons.append(f"asset_type:{context.asset_type.value}")
    if context.risk_mode is not None:
        if context.risk_mode in skill.applies_to.risk_modes:
            score += 2
            reasons.append(f"risk_mode:{context.risk_mode.value}")
        elif skill.risk == context.risk_mode:
            score += 1
            reasons.append(f"risk:{context.risk_mode.value}")
    context_terms = [
        str(term)
        for term in (*context.technologies, *context.services, *context.vulnerability_families)
        if str(term or "").strip()
    ]
    for tag in skill.tags:
        tag_lower = tag.lower()
        if any(term.lower() in tag_lower or tag_lower in term.lower() for term in context_terms):
            score += 3
            reasons.append(f"tag:{tag}")
            break
    phase = str(context.phase or "").strip()
    if phase:
        phase_tokens = {token for part in phase.split("_") for token in (part,)}
        if any(token in tag.lower() for tag in skill.tags for token in phase_tokens if token):
            score += 1
            reasons.append(f"phase:{phase}")
    return score, reasons


def _recommendation_sort_key(item: SkillRecommendation) -> tuple[float, int, int, int, str, str]:
    """Order equally relevant Skills by review quality before slug order.

    A published distilled Skill is eligible for reuse, but a curated built-in
    Skill should win an equal-score tie.  This keeps first-run recommendations
    stable while still allowing distilled Skills to rank normally when they
    provide a better context match.
    """

    skill = item.skill
    is_distilled = "distilled" in skill.tags or skill.name.startswith("distilled-")
    is_curated = bool(skill.review.reviewed_by)
    return (
        -(item.ranking_score or float(item.score)),
        -item.score,
        1 if is_distilled else 0,
        0 if is_curated else 1,
        skill.name,
        skill.version,
    )


def _learning_adjusted_score(score: int, summary, *, minimum_samples: int) -> tuple[float, tuple[str, ...]]:
    if summary is None or summary.run_count == 0:
        return float(score), ()
    if summary.run_count < minimum_samples:
        return float(score), (f"learning:insufficient_samples={summary.run_count}",)

    # Bayesian smoothing prevents a handful of perfect runs from dominating
    # semantic relevance. The confidence ramp reaches full weight at 20 real
    # observations; failures, blocked runs and excessive tool use reduce the
    # learned utility and are retained as auditable recommendation reasons.
    sample_count = summary.run_count
    smoothed_success = (summary.success_count + 2.0) / (sample_count + 4.0)
    smoothed_evidence = (summary.evidence_acceptance_count + 2.0) / (sample_count + 4.0)
    failure_rate = summary.failure_count / sample_count
    blocked_rate = summary.blocked_count / sample_count
    efficiency_penalty = min(summary.average_tool_calls / 100.0, 0.35)
    confidence = min(sample_count / 20.0, 1.0)
    utility = (
        (smoothed_success - 0.5) * 3.0
        + (smoothed_evidence - 0.5) * 2.0
        - failure_rate * 1.5
        - blocked_rate * 0.75
        - efficiency_penalty
    )
    ranking_score = max(0.0, float(score) + utility * confidence)
    reasons = [
        f"learning:runs={sample_count}",
        f"learning:success_rate={summary.success_rate:.3f}",
        f"learning:evidence_acceptance_rate={summary.evidence_acceptance_rate:.3f}",
    ]
    if summary.failure_categories:
        categories = ",".join(f"{name}:{count}" for name, count in sorted(summary.failure_categories.items()))
        reasons.append(f"learning:failure_categories={categories}")
    return ranking_score, tuple(reasons)


def _select_best_version_per_skill(recommendations: list[SkillRecommendation]) -> list[SkillRecommendation]:
    """Avoid returning duplicate versions while still using real A/B signals.

    Version comparisons remain observation-driven: no synthetic experiment
    samples are generated. When multiple approved versions exist, the variant
    with the strongest learned/relevance score is exposed to the Agent.
    """

    selected: dict[str, SkillRecommendation] = {}
    for item in recommendations:
        current = selected.get(item.skill.name)
        if current is None or _recommendation_sort_key(item) < _recommendation_sort_key(current):
            selected[item.skill.name] = item
    return list(selected.values())


def _score_overlap(
    label: str,
    skill_values: tuple[str, ...],
    context_values: tuple[str, ...],
    reasons: list[str],
    *,
    weight: int,
) -> int:
    overlap = sorted(set(skill_values) & set(context_values))
    reasons.extend(f"{label}:{value}" for value in overlap)
    return len(overlap) * weight
