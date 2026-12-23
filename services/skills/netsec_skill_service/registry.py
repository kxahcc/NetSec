from __future__ import annotations

import contextvars
import json
import mimetypes
import os
import re
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from collections.abc import Iterable
from typing import Any

import yaml

from .models import NetSecSkill, SkillKind, SkillStatus, SKILL_SCHEMA_VERSION


STANDARD_SKILL_NAME_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")
LOADABLE_SKILL_RESOURCE_SUFFIXES = frozenset(
    {".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".csv", ".xml", ".html", ".py", ".sh", ".ps1", ".js", ".ts"}
)
SKILL_RESOURCE_MAX_BYTES = 2 * 1024 * 1024
SKILL_RESOURCE_MAX_FILES = 256
SKILL_RESOURCE_IGNORED_PARTS = frozenset({".git", "__pycache__", "node_modules"})
SKILL_INDEX_FILENAME = "index.json"
SKILL_INDEX_SCHEMA_VERSION = "netsec.skill_index/1"
SKILL_CATALOG_CACHE_SCHEMA = "netsec.skill_catalog_cache/1"


def _file_stat(path: Path) -> os.stat_result | None:
    """Stat ``path`` only when it is a regular file."""

    try:
        if not path.is_file():
            return None
        return path.stat()
    except OSError:
        return None


def _catalog_root_signature(root: Path) -> list[list[Any]]:
    """Cheap change probe for one curated Skill catalog root.

    The probe is deliberately metadata-only, because the scan it guards is a
    cold-filesystem problem rather than a CPU problem: resolving the
    index-backed CyberStrike collection costs one existence probe per indexed
    entry (measured 8047 ``is_file()`` calls, 13s on a cold page cache) even
    though the whole catalog walk opens 12 files.

    What the probe covers:

    * adding/removing ``<root>/<name>`` moves the root directory mtime;
    * adding/removing ``<root>/<group>/<name>`` moves the group mtime;
    * editing ``<name>/SKILL.md`` is caught by its own mtime/size;
    * an ``index.json`` is authoritative for its subtree, so it is recorded by
      mtime/size instead of stat-ing the thousands of nested SKILL.md files.

    A root holding a Skill deeper than this probe can see is never snapshotted
    (see ``_scan_catalog_skills``), so the signature is only trusted for
    library shapes it fully describes.
    """

    try:
        root_stat = root.stat()
    except OSError:
        return []
    signature: list[list[Any]] = [["root", root_stat.st_mtime_ns]]
    root_index = _file_stat(root / SKILL_INDEX_FILENAME)
    if root_index is not None:
        signature.append(["root-index", root_index.st_mtime_ns, root_index.st_size])
    root_skill = _file_stat(root / "SKILL.md")
    if root_skill is not None:
        signature.append(["root-skill", root_skill.st_mtime_ns, root_skill.st_size])
    try:
        children = sorted(root.iterdir(), key=lambda item: item.name)
    except OSError:
        return []
    for child in children:
        if child.name.startswith(".") or child.name in SKILL_RESOURCE_IGNORED_PARTS:
            continue
        if not child.is_dir():
            continue
        try:
            child_mtime = child.stat().st_mtime_ns
        except OSError:
            continue
        row: list[Any] = ["dir", child.name, child_mtime]
        child_index = _file_stat(child / SKILL_INDEX_FILENAME)
        if child_index is not None:
            row += ["index", child_index.st_mtime_ns, child_index.st_size]
            signature.append(row)
            continue
        child_skill = _file_stat(child / "SKILL.md")
        if child_skill is not None:
            row += ["skill", child_skill.st_mtime_ns, child_skill.st_size]
        signature.append(row)
        try:
            grandchildren = sorted(child.iterdir(), key=lambda item: item.name)
        except OSError:
            continue
        for grandchild in grandchildren:
            if grandchild.name.startswith(".") or grandchild.name in SKILL_RESOURCE_IGNORED_PARTS:
                continue
            if not grandchild.is_dir():
                continue
            try:
                grandchild_mtime = grandchild.stat().st_mtime_ns
            except OSError:
                continue
            sub_row: list[Any] = ["sub", child.name, grandchild.name, grandchild_mtime]
            sub_skill = _file_stat(grandchild / "SKILL.md")
            if sub_skill is not None:
                sub_row += [sub_skill.st_mtime_ns, sub_skill.st_size]
            signature.append(sub_row)
    return signature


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
        self._cache: tuple[int, dict[str, Any]] | None = None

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
            next_payload = {**payload, "disabled_skills": sorted(disabled)}
            self.path.write_text(json.dumps(next_payload, ensure_ascii=False, indent=2), encoding="utf-8")
            self._cache = (self.path.stat().st_mtime_ns, next_payload)

    def _read(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"schema_version": "netsec.skill_availability/1", "disabled_skills": []}
        try:
            mtime_ns = self.path.stat().st_mtime_ns
        except OSError:
            return {"schema_version": "netsec.skill_availability/1", "disabled_skills": []}
        if self._cache is not None and self._cache[0] == mtime_ns:
            return self._cache[1]
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {"schema_version": "netsec.skill_availability/1", "disabled_skills": []}
        normalized = payload if isinstance(payload, dict) else {"disabled_skills": []}
        self._cache = (mtime_ns, normalized)
        return normalized


_ACTIVE_USER_OVERLAY: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "netsec_skill_user_overlay",
    default=None,
)


def set_skill_user_overlay(user_id: str) -> contextvars.Token:
    """Scope the next SkillRegistry reads/writes to one user's private skills.

    The overlay is context-local: the control plane applies it around a request
    or context-assembly call, and the registry prepends
    ``runtime/users/{user_id}/skills`` to its roots so user skills take
    precedence over the global library without copying or mutating it.
    """

    return _ACTIVE_USER_OVERLAY.set(str(user_id).strip())


def reset_skill_user_overlay(token: contextvars.Token) -> None:
    _ACTIVE_USER_OVERLAY.reset(token)


def active_skill_user_id() -> str | None:
    """Return the user whose private skill overlay is active in this context."""

    return _ACTIVE_USER_OVERLAY.get()


class SkillRegistry:
    def __init__(
        self,
        root: str | Path | None = None,
        *,
        extra_roots: tuple[str | Path, ...] = (),
        availability_store: SkillAvailabilityStore | None = None,
        plugin_root: str | Path | None = None,
        created_skills_root: str | Path | None = None,
        user_root: str | Path | None = None,
        catalog_cache_path: str | Path | None = None,
    ) -> None:
        if root is None:
            roots = (default_runtime_approved_skills_root(), default_skills_root(), *tuple(Path(item) for item in extra_roots))
        else:
            roots = (Path(root), *tuple(Path(item) for item in extra_roots))
        self.roots = tuple(dict.fromkeys(roots))
        self.root = self.roots[0]
        self.availability_store = availability_store or SkillAvailabilityStore()
        self.user_root = Path(user_root) if user_root is not None else Path("runtime/users")
        self.plugin_root = Path(plugin_root) if plugin_root is not None else (Path(root) if root is not None else default_skills_root())
        if created_skills_root is not None:
            self.created_skills_root = Path(created_skills_root)
        elif root is not None:
            # Explicit-root registries are disposable test/tenant trees, so
            # their created Skills remain inside that tree.
            self.created_skills_root = self.plugin_root
        else:
            configured_created_root = str(
                os.environ.get("NETSEC_RUNTIME_V3_CREATED_SKILLS_ROOT") or ""
            ).strip()
            self.created_skills_root = (
                Path(configured_created_root).expanduser()
                if configured_created_root
                else default_runtime_approved_skills_root()
            )
        if self.created_skills_root not in self.roots:
            self.roots = (self.created_skills_root, *self.roots)
        # The checked-in ``skills/`` directory is the operator's plugin
        # directory. A package copied there must not gain the stronger
        # "distilled experience" meaning from upstream frontmatter. Experience
        # is reserved for runs distilled and published by this system.
        self._enforce_plugin_directory_kind = root is None or plugin_root is not None
        self._catalog_lock = threading.RLock()
        self._metadata_cache: dict[str, _CachedSkillMetadata] = {}
        self._index_cache: dict[str, _CachedSkillIndex] = {}
        self._full_library_cache: tuple[NetSecSkill, ...] | None = None
        self._full_library_signature: tuple[tuple[str, int, int], ...] | None = None
        self._full_library_total: int | None = None
        self._overlay_total_cache: dict[str, int] = {}
        self._full_library_build_lock = threading.Lock()
        self._full_library_cache_path = Path("runtime/state/skill-library-cache.json")
        # The curated catalog used to be re-derived on every process start.
        # That walk is cheap, but resolving an index-backed vendor collection
        # probes one path per indexed entry, so the first /system/status after
        # a restart paid 13s of cold-cache ``stat`` calls.  The snapshot below
        # is validated by ``_catalog_root_signature`` before it is trusted.
        # Only the process-wide library registry (constructed without an
        # explicit root) shares the deployed sidecar.  A registry built around
        # one root -- a disposable test tree, a per-run directory -- keeps its
        # catalog in memory, so a temporary root can never leave an entry
        # behind in the runtime state that every later start would reload.
        if catalog_cache_path is not None:
            self._catalog_cache_path: Path | None = Path(catalog_cache_path)
        elif root is None:
            self._catalog_cache_path = Path("runtime/state/skill-catalog-cache.json")
        else:
            self._catalog_cache_path = None

    def _overlay_root(self) -> Path | None:
        user_id = _ACTIVE_USER_OVERLAY.get()
        if not user_id:
            return None
        return self.user_root / user_id / "skills"

    def _effective_roots(self) -> tuple[Path, ...]:
        overlay = self._overlay_root()
        if overlay is None:
            return self.roots
        return (overlay, *self.roots)

    def _effective_plugin_root(self) -> Path:
        overlay = self._overlay_root()
        return overlay if overlay is not None else self.created_skills_root

    def _effective_availability_store(self) -> SkillAvailabilityStore:
        overlay = self._overlay_root()
        if overlay is None:
            return self.availability_store
        return SkillAvailabilityStore(overlay.parent / "skill-availability.json")

    def list_skills(
        self,
        *,
        statuses: tuple[SkillStatus, ...] = (SkillStatus.APPROVED,),
        include_disabled: bool = False,
    ) -> tuple[NetSecSkill, ...]:
        loaded: list[NetSecSkill] = []
        seen: set[tuple[str, str]] = set()
        overlay = self._overlay_root()
        availability = self._effective_availability_store()
        for root in self._effective_roots():
            if not root.exists():
                continue
            for skill in self._catalog_skills(root):
                is_plugin = (
                    self._enforce_plugin_directory_kind
                    and skill.path
                    and (
                        _is_within(Path(skill.path), self.plugin_root)
                        or _is_within(Path(skill.path), self.created_skills_root)
                        or (overlay is not None and _is_within(Path(skill.path), overlay))
                    )
                )
                if is_plugin:
                    skill = skill.model_copy(update={"kind": SkillKind.PLUGIN})
                key = (skill.name, skill.version)
                if (
                    skill.status in statuses
                    and key not in seen
                    and (include_disabled or availability.is_enabled(skill.name))
                ):
                    loaded.append(skill)
                    seen.add(key)
        return tuple(sorted(loaded, key=lambda item: (item.name, item.version)))

    def get_skill(
        self,
        name: str,
        *,
        include_disabled: bool = False,
        allow_full_library: bool = True,
    ) -> NetSecSkill:
        normalized = name.strip().lower()
        matches = [
            skill
            for skill in self.list_skills(statuses=(SkillStatus.APPROVED,), include_disabled=include_disabled)
            if skill.name == normalized
        ]
        if not matches and allow_full_library:
            matches = [
                skill
                for skill in self._full_library()
                if skill.name == normalized and skill.status is SkillStatus.APPROVED
            ]
        if not matches:
            raise FileNotFoundError(f"Skill not found: {name}")
        return _load_skill_body(matches[-1])

    def library_total(self) -> int:
        """Fast count of every discoverable SKILL.md in the library roots.

        This is intentionally a directory walk (no file reads) so the total
        reflects the whole searchable library while the curated catalog stays
        lightweight for context assembly.
        """

        overlay_key = str(self._overlay_root() or "")
        if overlay_key:
            cached = self._overlay_total_cache.get(overlay_key)
            if cached is not None:
                return cached
        elif self._full_library_total is not None:
            return self._full_library_total
        total = 0
        for root in self._effective_roots():
            if not root.exists():
                continue
            for _current_dir, dir_names, file_names in os.walk(root):
                dir_names[:] = sorted(
                    name
                    for name in dir_names
                    if not name.startswith(".") and name not in SKILL_RESOURCE_IGNORED_PARTS
                )
                if "SKILL.md" in file_names:
                    total += 1
        if overlay_key:
            self._overlay_total_cache[overlay_key] = total
        else:
            self._full_library_total = total
        return total

    def _full_library(self) -> tuple[NetSecSkill, ...]:
        """Load metadata for every Skill in the library (not just curated).

        The walk is index-aware: any directory carrying ``index.json`` loads
        its lightweight metadata from the index and does not recurse, so a
        large vendor collection (e.g. CyberStrike's thousands of SKILL.md
        files) costs one index read instead of thousands of frontmatter
        parses.  Plain SKILL.md directories keep the per-file frontmatter
        path (parallelized, per-file cached); subsequent calls reuse the
        cached tree until the signature changes.
        """

        signature: list[tuple[str, int, int]] = []
        indexed_paths: set[str] = set()
        for root in self._effective_roots():
            if not root.exists():
                continue
            for current_dir, dir_names, file_names in os.walk(root):
                current = Path(current_dir)
                dir_names[:] = sorted(
                    name
                    for name in dir_names
                    if not name.startswith(".") and name not in SKILL_RESOURCE_IGNORED_PARTS
                )
                if SKILL_INDEX_FILENAME in file_names:
                    index_path = current / SKILL_INDEX_FILENAME
                    try:
                        index_stat = index_path.stat()
                    except OSError:
                        continue
                    # Only a non-empty index is authoritative for its subtree.
                    # An empty vendor placeholder must not hide nested skills
                    # that still need to be discoverable through the full
                    # library walk.
                    try:
                        indexed_count = len(self._load_skill_index(index_path))
                    except (OSError, ValueError, TypeError, json.JSONDecodeError):
                        indexed_count = 0
                    if not indexed_count:
                        continue
                    signature.append((str(index_path.resolve()), index_stat.st_mtime_ns, index_stat.st_size))
                    indexed_paths.add(str(index_path.resolve()))
                    dir_names[:] = []
                    continue
                if "SKILL.md" not in file_names:
                    continue
                skill_path = current / "SKILL.md"
                try:
                    stat = skill_path.stat()
                    signature.append((str(skill_path.resolve()), stat.st_mtime_ns, stat.st_size))
                except OSError:
                    continue
        signature.sort()
        with self._catalog_lock:
            if self._full_library_cache is not None and self._full_library_signature == tuple(signature):
                return self._full_library_cache
            persisted = self._load_persisted_full_library(signature)
            if persisted is not None:
                self._full_library_cache = persisted
                self._full_library_signature = tuple(signature)
                return persisted

        paths = [Path(item[0]) for item in signature]
        with self._full_library_build_lock:
            with self._catalog_lock:
                if self._full_library_cache is not None and self._full_library_signature == tuple(signature):
                    return self._full_library_cache
            result = self._build_full_library(paths, signature)
            self._persist_full_library_cache(result, signature)
            return result

    def _load_persisted_full_library(self, signature: list[tuple[str, int, int]]) -> tuple[NetSecSkill, ...] | None:
        try:
            payload = json.loads(self._full_library_cache_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        if payload.get("schema_version") != "netsec.skill_library_cache/1":
            return None
        if [list(item) for item in signature] != payload.get("signature"):
            return None
        try:
            return tuple(
                NetSecSkill.model_validate(row)
                for row in payload.get("skills", ())
                if isinstance(row, dict)
            )
        except (ValueError, TypeError):
            return None

    def _persist_full_library_cache(self, skills: tuple[NetSecSkill, ...], signature: list[tuple[str, int, int]]) -> None:
        try:
            payload = {
                "schema_version": "netsec.skill_library_cache/1",
                "signature": [list(item) for item in signature],
                "skills": [skill.model_dump(mode="json") for skill in skills],
            }
            self._full_library_cache_path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self._full_library_cache_path.with_suffix(".tmp")
            temporary.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
            os.replace(temporary, self._full_library_cache_path)
        except Exception:  # noqa: BLE001 - cache persistence is best-effort.
            pass

    def _build_full_library(
        self,
        paths: list[Path],
        signature: list[tuple[str, int, int]],
    ) -> tuple[NetSecSkill, ...]:
        """Load and cache the full library under the single-flight build lock."""

        def _load(path: Path) -> NetSecSkill | None:
            try:
                return self._load_library_metadata(path)
            except (OSError, ValueError, TypeError, yaml.YAMLError):
                return None

        loaded: list[NetSecSkill] = []
        # Index files expand to their lightweight entries without reading
        # SKILL.md bodies; plain SKILL.md paths load frontmatter in parallel.
        for path in paths:
            if path.name == SKILL_INDEX_FILENAME:
                try:
                    loaded.extend(self._load_skill_index(path))
                except (OSError, ValueError, TypeError, json.JSONDecodeError):
                    continue
        skill_paths = [path for path in paths if path.name != SKILL_INDEX_FILENAME]
        workers = min(16, max(1, len(skill_paths)))
        if skill_paths:
            if workers <= 1:
                loaded.extend(
                    item
                    for item in (_load(path) for path in skill_paths)
                    if item is not None
                )
            else:
                with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="skill-library") as pool:
                    futures = [pool.submit(_load, path) for path in skill_paths]
                    for future in as_completed(futures):
                        skill = future.result()
                        if skill is not None:
                            loaded.append(skill)
        result = tuple(loaded)
        seen: set[tuple[str, str]] = set()
        deduped: list[NetSecSkill] = []
        for skill in result:
            key = (skill.name, skill.version)
            if key in seen:
                continue
            seen.add(key)
            deduped.append(skill)
        final = tuple(deduped)
        with self._catalog_lock:
            self._full_library_cache = final
            self._full_library_signature = tuple(signature)
        return final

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
        curated = self.list_skills(include_disabled=include_disabled)
        curated_names = {skill.name for skill in curated}
        full_library = tuple(
            skill
            for skill in self._full_library()
            if skill.name not in curated_names
            and skill.status is SkillStatus.APPROVED
        )
        for skill in (*curated, *full_library):
            if skill.kind is SkillKind.EXPERIENCE and not include_experience:
                continue
            fields = _skill_search_fields(skill)
            document = " ".join(value for value in fields.values() if value)
            score = 0
            reasons: list[str] = []
            normalized_name = skill.name.replace("-", " ").replace("_", " ")
            if normalized_query and normalized_query in fields["name"]:
                score += 30
                reasons.append("phrase:name")
            elif normalized_query and normalized_query in document:
                score += 20
                reasons.append("phrase")
            for term in query_terms:
                if term in normalized_name:
                    score += 12
                    reasons.append(f"name:{term}")
                    continue
                # The order of ``_FIELD_WEIGHTS`` is the priority order: a declared
                # category/CWE/technology outranks a word that merely appears in the
                # summary, and the reason says which field it hit.
                for field, weight in _FIELD_WEIGHTS:
                    if field == "name":
                        continue
                    if term in fields.get(field, ""):
                        score += weight
                        reasons.append(f"{field}:{term}")
                        break
            if skill.review.sanitized:
                score += 1
            if not normalized_query or score > 1:
                ranked.append((skill, score, tuple(dict.fromkeys(reasons))))
        ranked.sort(key=lambda item: (-item[1], item[0].name, item[0].version))
        return tuple(ranked[: max(1, min(max_results, 100))])

    def closest(
        self,
        query: str,
        *,
        limit: int = 3,
        exclude: Iterable[str] = (),
    ) -> tuple[str, ...]:
        """The nearest Skill names to a query that found nothing.

        "No match" on its own tells the model nothing about whether the library is
        empty, whether its wording was wrong, or whether it should search again -- so a
        miss has to come with the closest names and the field that matched them
        (C14).  Same scorer, same deterministic order as :meth:`search`; this only
        changes the cut-off.
        """

        excluded = {str(name).strip().lower() for name in exclude}
        ranked = self.search(query, max_results=100, include_disabled=True)
        names = [
            skill.name
            for skill, _score, _reasons in ranked
            if skill.name.strip().lower() not in excluded
        ]
        return tuple(names[: max(1, min(limit, 10))])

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
        """Load one root's curated catalog, reusing an on-disk snapshot.

        A cold start re-reads this projection before the console can render
        anything.  The snapshot is keyed by ``_catalog_root_signature``, so a
        matching signature is served without touching the thousands of files
        under an index-backed collection, while any add/remove/edit the
        signature can see forces a fresh scan.
        """

        signature = _catalog_root_signature(root)
        if signature:
            persisted = self._load_persisted_catalog(root, signature)
            if persisted is not None:
                return persisted
        skills, snapshotable = self._scan_catalog_skills(root)
        if signature and snapshotable:
            self._persist_catalog(root, signature, skills)
        return skills

    def _scan_catalog_skills(self, root: Path) -> tuple[tuple[NetSecSkill, ...], bool]:
        """Walk one root and report whether the cheap signature covers it."""

        loaded: list[NetSecSkill] = []
        snapshotable = True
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
            if "SKILL.md" not in file_names:
                continue
            if len(current.relative_to(root).parts) >= 3:
                # ``_catalog_root_signature`` only describes two directory
                # levels; a Skill found below that could change without the
                # signature noticing, so this root must keep rescanning.  Only
                # a directory that actually holds SKILL.md counts -- resource
                # subdirectories reach this depth too and hold no catalog entry.
                snapshotable = False
            skill_path = current / "SKILL.md"
            try:
                skill = self._load_skill_metadata(skill_path)
            except (OSError, ValueError, TypeError, yaml.YAMLError):
                continue
            loaded.append(skill)
        return tuple(loaded), snapshotable

    def _read_catalog_cache(self) -> dict[str, Any]:
        if self._catalog_cache_path is None:
            return {}
        try:
            payload = json.loads(self._catalog_cache_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}
        if not isinstance(payload, dict) or payload.get("schema_version") != SKILL_CATALOG_CACHE_SCHEMA:
            return {}
        return payload

    def _load_persisted_catalog(self, root: Path, signature: list[list[Any]]) -> tuple[NetSecSkill, ...] | None:
        if self._catalog_cache_path is None:
            return None
        payload = self._read_catalog_cache()
        roots = payload.get("roots")
        entry = roots.get(str(root)) if isinstance(roots, dict) else None
        if not isinstance(entry, dict) or entry.get("signature") != signature:
            return None
        try:
            return tuple(
                NetSecSkill.model_validate(row)
                for row in entry.get("skills", ())
                if isinstance(row, dict)
            )
        except (ValueError, TypeError):
            return None

    def _persist_catalog(
        self,
        root: Path,
        signature: list[list[Any]],
        skills: tuple[NetSecSkill, ...],
    ) -> None:
        if self._catalog_cache_path is None:
            return
        try:
            payload = self._read_catalog_cache()
            roots = payload.get("roots")
            roots = dict(roots) if isinstance(roots, dict) else {}
            # Drop entries whose root no longer exists, so a removed collection
            # (or a disposable root) cannot accumulate in the sidecar forever.
            roots = {name: value for name, value in roots.items() if Path(name).exists()}
            roots[str(root)] = {
                "signature": signature,
                "skills": [skill.model_dump(mode="json") for skill in skills],
            }
            next_payload = {"schema_version": SKILL_CATALOG_CACHE_SCHEMA, "roots": roots}
            self._catalog_cache_path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self._catalog_cache_path.with_suffix(".tmp")
            temporary.write_text(json.dumps(next_payload, ensure_ascii=False), encoding="utf-8")
            os.replace(temporary, self._catalog_cache_path)
        except Exception:  # noqa: BLE001 - cache persistence is best-effort.
            pass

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

    def _load_library_metadata(self, skill_path: Path) -> NetSecSkill:
        """Load frontmatter for one full-library Skill, treating approved
        vendor files without an explicit sanitized marker as sanitized.

        The curated index entries carry explicit review metadata, but the
        thousands of nested library files frequently omit it.  They must
        remain searchable and loadable by exact name; experience distillation
        and operator publication still require the normal Human Gate.
        """

        stat = skill_path.stat()
        cache_key = str(skill_path.resolve())
        with self._catalog_lock:
            cached = self._metadata_cache.get(cache_key)
            if cached and cached.mtime_ns == stat.st_mtime_ns and cached.size == stat.st_size:
                return cached.skill
        skill = load_skill_metadata(skill_path, default_sanitized=True)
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
        if not isinstance(payload, dict) or not isinstance(payload.get("skills"), list):
            raise ValueError(f"Unsupported Skill index: {index_path}")
        indexed: list[NetSecSkill] = []
        index_root = index_path.parent.resolve()
        skill_paths_by_name: dict[str, Path] = {}
        # Prefer the conventional <index_root>/<name>/SKILL.md layout so large
        # collections never trigger a full rglob over thousands of files.
        missing_names: list[str] = []
        for item in payload.get("skills", ()):
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "").strip().lower()
            if not name:
                continue
            direct = index_root / name / "SKILL.md"
            if direct.is_file():
                skill_paths_by_name[name] = direct
            else:
                missing_names.append(name)
        if missing_names:
            # Only entries whose directory name differs from their indexed
            # name pay for one directory walk.
            for candidate in index_root.rglob("SKILL.md"):
                if candidate.is_file():
                    skill_paths_by_name.setdefault(candidate.parent.name.lower(), candidate)
        for item in payload.get("skills", ()):
            if not isinstance(item, dict):
                continue
            try:
                skill = _skill_from_index_entry(
                    item,
                    index_root=index_root,
                    resolved_path=skill_paths_by_name.get(str(item.get("name") or "").strip().lower()),
                )
            except (ValueError, TypeError, OSError):
                continue
            if skill is not None:
                indexed.append(skill)
        result = tuple(indexed)
        with self._catalog_lock:
            self._index_cache[cache_key] = _CachedSkillIndex(stat.st_mtime_ns, stat.st_size, result)
        return result

    def is_enabled(self, name: str) -> bool:
        return self._effective_availability_store().is_enabled(name)

    def set_enabled(self, name: str, enabled: bool) -> NetSecSkill:
        skill = self.get_skill(name, include_disabled=True)
        self._effective_availability_store().set_enabled(skill.name, enabled)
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
        path = self._effective_plugin_root() / skill.name / "SKILL.md"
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

def default_skills_root() -> Path:
    return Path(__file__).resolve().parents[3] / "skills"


def default_runtime_approved_skills_root() -> Path:
    return Path("runtime/approved-skills")


def load_skill_file(path: str | Path) -> NetSecSkill:
    skill_path = Path(path)
    text = skill_path.read_text(encoding="utf-8")
    return load_skill_markdown(text, path=str(skill_path))


def load_skill_metadata(path: str | Path, *, default_sanitized: bool = False) -> NetSecSkill:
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
    if (
        default_sanitized
        and metadata.get("status") == SkillStatus.APPROVED.value
        and not bool((metadata.get("review") or {}).get("sanitized"))
    ):
        metadata["review"] = {**(metadata.get("review") or {}), "sanitized": True}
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


def _slugify_skill_name(value: str) -> str:
    """Derive a stable lowercase slug from human-readable upstream names."""

    slug = re.sub(r"[^a-z0-9_.-]+", "-", str(value or "").strip().lower())
    slug = re.sub(r"[-_.]{2,}", "-", slug).strip("-._")
    if not slug:
        return ""
    if not slug[0].isalnum():
        slug = f"skill-{slug}"
    return slug[:128]


def _normalize_frontmatter(frontmatter: dict[str, Any]) -> dict[str, Any]:
    normalized = dict(frontmatter)
    common_skill = "schema_version" not in normalized
    raw_name = str(normalized.get("name") or "").strip()
    slug_name = _slugify_skill_name(raw_name)
    original_name = ""
    if slug_name:
        if slug_name != raw_name.strip().lower():
            original_name = raw_name
        normalized["name"] = slug_name
    elif raw_name:
        raise ValueError(f"Skill name cannot be slugified: {raw_name[:80]}")
    if "description" in normalized and "summary" not in normalized:
        description_value = normalized.pop("description")
        if isinstance(description_value, str) and description_value.strip():
            normalized["summary"] = description_value.strip()
    else:
        normalized.pop("description", None)
    if "allowed-tools" in normalized and "allowed_tools" not in normalized:
        normalized["allowed_tools"] = normalized.pop("allowed-tools")
    normalized.setdefault("schema_version", SKILL_SCHEMA_VERSION)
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
    if original_name:
        extension_metadata.setdefault("original_name", original_name)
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


def _skill_from_index_entry(
    item: dict[str, Any],
    *,
    index_root: Path,
    resolved_path: Path | None = None,
) -> NetSecSkill | None:
    """Build lightweight metadata for one indexed Skill without parsing SKILL.md.

    Supports the internal generated index schema (path + full metadata) and
    the CyberStrike upstream ``index.json`` schema (name + description +
    files). The latter keeps the catalog fast for large vendor collections:
    only the index file is read, never thousands of SKILL.md files.
    """

    relative_path = str(item.get("path") or "").strip()
    name = str(item.get("name") or "").strip()
    if relative_path:
        candidate = Path(relative_path)
        if candidate.is_absolute() or any(part in {"", ".", ".."} for part in candidate.parts):
            return None
        skill_path = (index_root / candidate).resolve()
    elif name:
        direct = index_root / name / "SKILL.md"
        skill_path = direct.resolve() if direct.is_file() else resolved_path
        if skill_path is None:
            return None
    else:
        return None
    if not skill_path.is_relative_to(index_root) or skill_path.name != "SKILL.md" or not skill_path.is_file():
        return None

    metadata = item.get("metadata")
    if isinstance(metadata, dict):
        frontmatter = dict(metadata)
        frontmatter.pop("path", None)
        frontmatter.pop("body", None)
    else:
        frontmatter = {
            "name": name,
            "description": str(item.get("description") or "").strip() or name,
            "tags": item.get("tags") if isinstance(item.get("tags"), list) else (),
            "sanitized": True,
            "reviewed_by": "cyberstrike-upstream",
        }
        for key in ("category", "owasp_id", "cis_id", "verified", "tech_stack", "cwe_ids", "prerequisites", "chains_with"):
            if item.get(key) not in (None, "", [], ()):
                frontmatter[key] = item[key]
    normalized = _normalize_frontmatter(frontmatter)
    normalized["path"] = str(skill_path)
    normalized["body"] = ""
    normalized.setdefault("status", SkillStatus.APPROVED.value)
    normalized["review"] = {
        "sanitized": True,
        "reviewed_by": "cyberstrike-upstream",
        "notes": "Imported from the skill collection index.json.",
    }
    extension_metadata = dict(normalized.get("metadata") or {})
    extension_metadata.setdefault("upstream", "cyberstrike")
    if str(item.get("verified") or ""):
        extension_metadata["verified"] = str(item["verified"])
    if isinstance(item.get("files"), list):
        extension_metadata["index_files"] = [str(entry) for entry in item["files"]]
    normalized["metadata"] = extension_metadata
    try:
        return NetSecSkill.model_validate(normalized)
    except (ValueError, TypeError):
        return None


def _metadata_values(skill: NetSecSkill, key: str) -> set[str]:
    value = skill.metadata.get(key)
    if value is None:
        return set()
    if isinstance(value, str):
        return {value.strip().lower()} if value.strip() else set()
    if isinstance(value, (list, tuple, set)):
        return {str(item).strip().lower() for item in value if str(item).strip()}
    return {str(value).strip().lower()} if str(value).strip() else set()


#: Which class of field a query term matched, and what that is worth.  A term that
#: hits a Skill's *declared applicability* (its category, CWE, tech stack, tools) says
#: far more than the same word appearing somewhere in its prose.  Ranking used to treat
#: every match the same, so a Skill that merely mentioned a word could outrank the one
#: that declared it -- the reason the model got generic methodology back.
_FIELD_WEIGHTS: tuple[tuple[str, int], ...] = (
    ("name", 12),
    ("metadata", 8),
    ("applies_to", 6),
    ("tool", 4),
    ("tag", 4),
    ("text", 2),
)


def _skill_search_fields(skill: NetSecSkill) -> dict[str, str]:
    """One Skill's searchable text, split by the field class it came from."""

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

    def _join(values: Any) -> str:
        return " ".join(str(item).lower() for item in values if str(item).strip())

    return {
        "name": _join((skill.name,)),
        "metadata": _join(metadata_values),
        "applies_to": _join(
            (
                *applies_to.technologies,
                *applies_to.services,
                *applies_to.vulnerability_families,
                *(value.value for value in applies_to.asset_types),
            )
        ),
        "tool": _join(skill.allowed_tools),
        "tag": _join(skill.tags),
        "text": _join((skill.title or "", skill.summary)),
    }


def _skill_search_document(skill: NetSecSkill) -> str:
    """Every field joined: the haystack for the coarse "does it mention this at all"."""

    return " ".join(value for value in _skill_search_fields(skill).values() if value)
