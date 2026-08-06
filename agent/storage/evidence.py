from __future__ import annotations

import json
import shutil
import hashlib
import threading
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agent.core.models import PolicyDecision, ToolOutput
from agent.core.redaction import redact_secrets


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class EvidenceStore:
    def __init__(self, output_root: str | Path, run_id: str | None = None) -> None:
        self.output_root = Path(output_root)
        self.run_id = run_id or self._new_unique_run_id(self.output_root)
        self.run_dir = self.output_root / self.run_id
        self.evidence_dir = self.run_dir / "evidence"
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        self.timeline_path = self.run_dir / "timeline.jsonl"
        self.report_json_path = self.run_dir / "report.json"
        self.artifact_index_path = self.run_dir / "artifact-index.jsonl"
        self._artifact_counter = self._load_artifact_counter()
        self._lock = threading.RLock()

    def record_event(self, event_type: str, payload: dict[str, Any]) -> None:
        with self._lock:
            event = {
                "timestamp": utc_now(),
                "event_type": event_type,
                "payload": _jsonable(payload),
            }
            with self.timeline_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(event, ensure_ascii=False) + "\n")

    def record_policy_decision(self, decision: PolicyDecision) -> None:
        self.record_event("policy_decision", {"decision": decision})

    def record_tool_output(self, output: ToolOutput) -> None:
        self.record_event("tool_output", {"output": output})

    def write_text_artifact(self, name: str, content: str) -> Path:
        with self._lock:
            path = self.evidence_dir / _safe_name(name)
            path.write_text(content, encoding="utf-8", errors="replace")
            return path

    def write_tool_artifact(
        self,
        tool_id: str,
        stream: str,
        content: str,
        *,
        suffix: str = "txt",
        metadata: dict[str, Any] | None = None,
    ) -> Path:
        """Write raw tool output without overwriting earlier invocations.

        Helper artifacts intentionally remain predictable via write_text_artifact.
        Raw stdout/stderr needs a stable audit trail because later calls to the
        same tool may contain different evidence.
        """

        with self._lock:
            self._artifact_counter += 1
            safe_tool = _safe_artifact_segment(tool_id, max_length=24)
            safe_stream = _safe_name(stream)
            safe_suffix = _safe_name(suffix.lstrip(".") or "txt")
            timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
            name = f"{self._artifact_counter:06d}.{timestamp}.{safe_tool}.{safe_stream}.{safe_suffix}"
            path = self.evidence_dir / name
            path.write_text(content, encoding="utf-8", errors="replace")
            latest = self.evidence_dir / f"latest.{safe_tool}.{safe_stream}.{safe_suffix}"
            try:
                shutil.copyfile(path, latest)
            except OSError:
                latest = path
            record = {
                "timestamp": utc_now(),
                "sequence": self._artifact_counter,
                "tool_id": tool_id,
                "stream": stream,
                "path": str(path),
                "latest_path": str(latest),
                "bytes": len(content.encode("utf-8", errors="replace")),
                "chars": len(content),
                "metadata": metadata or {},
            }
            with self.artifact_index_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(_jsonable(record), ensure_ascii=False) + "\n")
            return path

    def write_report_json(self, payload: dict[str, Any]) -> None:
        with self._lock:
            self.report_json_path.write_text(
                json.dumps(_jsonable(payload), ensure_ascii=False, indent=2),
                encoding="utf-8",
            )

    @staticmethod
    def _new_run_id() -> str:
        return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

    @classmethod
    def _new_unique_run_id(cls, output_root: Path) -> str:
        base = cls._new_run_id()
        if not (output_root / base).exists():
            return base
        for index in range(1, 1000):
            candidate = f"{base}-{index:03d}"
            if not (output_root / candidate).exists():
                return candidate
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        return timestamp

    def _load_artifact_counter(self) -> int:
        if not self.artifact_index_path.exists():
            return 0
        last = 0
        try:
            for line in self.artifact_index_path.read_text(encoding="utf-8", errors="replace").splitlines():
                if not line.strip():
                    continue
                payload = json.loads(line)
                last = max(last, int(payload.get("sequence") or 0))
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            return 0
        return last


def _safe_name(name: str) -> str:
    cleaned = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in name)
    return cleaned[:180] or "artifact.txt"


def _safe_artifact_segment(name: str, *, max_length: int) -> str:
    cleaned = _safe_name(name)
    if len(cleaned) <= max_length:
        return cleaned
    digest = hashlib.sha256(str(name).encode("utf-8", errors="replace")).hexdigest()[:12]
    prefix_length = max(8, max_length - len(digest) - 1)
    return f"{cleaned[:prefix_length].rstrip('._-')}_{digest}"


def _jsonable(value: Any) -> Any:
    value = redact_secrets(value)
    if is_dataclass(value):
        return _jsonable(asdict(value))
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_jsonable(v) for v in value]
    if hasattr(value, "value") and isinstance(value.value, str):
        return value.value
    return value
