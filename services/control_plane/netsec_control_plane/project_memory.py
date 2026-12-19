from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class ProjectMemorySection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=80)
    title: str = Field(default="", max_length=160)
    content: str = Field(default="", max_length=20000)


class ProjectMemoryDocument(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.project_memory/1"] = "netsec.project_memory/1"
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_by: str = "system"
    sections: tuple[ProjectMemorySection, ...] = Field(default_factory=tuple, max_length=16)


class ProjectMemoryUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    sections: tuple[ProjectMemorySection, ...] = Field(default_factory=tuple, max_length=16)
    reason: str = Field(default="", max_length=800)


class LocalProjectMemoryStore:
    """File-backed project-level persistent instructions (CLAUDE.md/AGENTS.md style).

    The content is global across engagements for the same deployment and is
    injected into every worker prompt as a fixed, operator-editable context
    section (G58).
    """

    def __init__(self, path: str | Path = "runtime/config/project-memory.json") -> None:
        self.path = Path(path)
        self._lock = threading.Lock()

    def load(self) -> ProjectMemoryDocument:
        if not self.path.exists():
            return ProjectMemoryDocument()
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            return ProjectMemoryDocument.model_validate(raw)
        except Exception:  # noqa: BLE001 - corrupt store must not break the plane.
            return ProjectMemoryDocument()

    def save(self, request: ProjectMemoryUpdateRequest) -> ProjectMemoryDocument:
        document = ProjectMemoryDocument(
            updated_at=datetime.now(timezone.utc),
            updated_by=request.actor_id,
            sections=request.sections,
        )
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            temp_path = self.path.with_suffix(self.path.suffix + ".tmp")
            temp_path.write_text(
                json.dumps(document.model_dump(mode="json"), indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            temp_path.replace(self.path)
        return document

    def response(self) -> ProjectMemoryDocument:
        return self.load()


def compact_project_memory_for_prompt(document: ProjectMemoryDocument | None, *, limit_sections: int = 4, chars: int = 1500) -> list[dict[str, Any]]:
    """Return the bounded prompt-facing projection of project memory."""

    if document is None:
        return []
    rows: list[dict[str, Any]] = []
    total_chars = 0
    for section in document.sections[:limit_sections]:
        content = section.content.strip()
        if not content:
            continue
        clipped = content[:chars]
        total_chars += len(clipped)
        if total_chars > 4000:
            break
        rows.append(
            {
                "id": section.id,
                "title": section.title or section.id,
                "content": clipped,
            }
        )
    return rows

