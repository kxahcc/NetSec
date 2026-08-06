from __future__ import annotations

from collections import Counter
from dataclasses import asdict, is_dataclass
from hashlib import sha256
import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agent.core.models import Scope
from agent.core.run_state import load_run_state
from agent.core.tool_registry import ToolRegistry
from agent.core.redaction import redact_secrets


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class SessionStore:
    """Persist LLM transcript, checkpoints, and runtime snapshots.

    This layer is intentionally separate from EvidenceStore:
    - EvidenceStore keeps raw artifacts and report material.
    - SessionStore keeps recovery state for resume / replay / task management.
    """

    def __init__(self, run_dir: str | Path, run_id: str, *, create: bool = True) -> None:
        self.run_dir = Path(run_dir)
        self.run_id = run_id
        self.session_dir = self.run_dir / "session"
        self.checkpoints_dir = self.session_dir / "checkpoints"
        self.snapshots_dir = self.session_dir / "snapshots"
        self.transcript_path = self.session_dir / "transcript.jsonl"
        self.session_path = self.session_dir / "session.json"
        self.recap_path = self.session_dir / "recap.json"
        self.context_path = self.session_dir / "context.json"
        self.v2_agent_context_path = self.session_dir / "v2-agent-context.json"
        self.tool_runtime_manifest_path = self.session_dir / "tool-runtime-manifest.json"
        self.llm_usage_path = self.session_dir / "llm-usage.json"
        self.metasploit_path = self.session_dir / "metasploit.json"
        self.kali_shell_path = self.session_dir / "kali-shell.json"
        self.latest_checkpoint_path = self.checkpoints_dir / "latest.json"
        self.snapshot_manifest_path = self.snapshots_dir / "manifest.json"
        self._lock = threading.RLock()
        if create:
            self._ensure_dirs()
        self._index = self._load_index()

    @classmethod
    def open_existing(cls, run_dir: str | Path, run_id: str) -> "SessionStore":
        return cls(run_dir, run_id, create=False)

    def record_start(
        self,
        *,
        config: Any,
        intent: Any,
        scope: Any,
        tools: list[Any],
        system_prompt: str,
    ) -> None:
        self._ensure_dirs()
        self.write_snapshot("config.json", config)
        self.write_snapshot("intent.json", intent)
        self.write_snapshot("scope.json", scope)
        self.write_snapshot("tools.json", tools)
        self.write_snapshot(
            "prompt.json",
            {
                "system_prompt": system_prompt,
                "cache_design": {
                    "kind": "append_only_transcript_cache_design_v1",
                    "stable_prefix": "system prompt + cache_prefix_message + bootstrap tool schema",
                    "dynamic_suffix": "append-only user deltas, assistant messages, tool compact feedback, event deltas",
                        "detail_loading": "Tool Runtime resource_read/tool_search/tool_detail/prompt_get/knowledge_search/knowledge_get_chunk/knowledge_get_section/knowledge_verify_citation",
                },
            },
        )
        config_llm = _get_attr(config, "llm", None)
        snapshot_hashes = self._snapshot_hash_map()
        self.write_snapshot(
            "metadata.json",
            {
                "run_id": self.run_id,
                "session_version": 1,
                "tool_count": len(tools),
                "llm_provider": _get_attr(config_llm, "provider", ""),
                "llm_model": _get_attr(config_llm, "model", ""),
                "llm_base_url": _get_attr(config_llm, "base_url", ""),
                "llm_api_path": _get_attr(config_llm, "api_path", ""),
                "llm_auth_env": _get_attr(config_llm, "auth_env", ""),
                "snapshot_hashes": snapshot_hashes,
            },
        )
        metadata_sha = _sha256_file(self.snapshots_dir / "metadata.json")
        self._update_index(
            {
                "run_id": self.run_id,
                "created_at": self._index.get("created_at") or utc_now(),
                "updated_at": utc_now(),
                "turn_count": int(self._index.get("turn_count", 0)),
                "checkpoint_count": int(self._index.get("checkpoint_count", 0)),
                "latest_checkpoint": self._index.get("latest_checkpoint"),
                "latest_checkpoint_at": self._index.get("latest_checkpoint_at"),
                "latest_phase": self._index.get("latest_phase", ""),
                "latest_step_index": int(self._index.get("latest_step_index", 0)),
                "mode": _get_attr(intent, "mode", self._index.get("mode", "")),
                "planner": _get_attr(intent, "planner", self._index.get("planner", "")),
                "target_input_type": _get_attr(intent, "target_input_type", self._index.get("target_input_type", "")),
                "selected_target": _get_attr(intent, "selected_target", self._index.get("selected_target", "")),
                "pending_actions": list(self._index.get("pending_actions", [])),
                "last_control_action": self._index.get("last_control_action", ""),
                "last_control_reason": self._index.get("last_control_reason", ""),
                "recommended_skills": list(self._index.get("recommended_skills", [])),
                "loaded_skills": list(self._index.get("loaded_skills", [])),
                "recommended_knowledge": list(self._index.get("recommended_knowledge", [])),
                "loaded_knowledge": list(self._index.get("loaded_knowledge", [])),
                "llm_provider": _get_attr(config_llm, "provider", self._index.get("llm_provider", "")),
                "llm_model": _get_attr(config_llm, "model", self._index.get("llm_model", "")),
                "llm_base_url": _get_attr(config_llm, "base_url", self._index.get("llm_base_url", "")),
                "llm_api_path": _get_attr(config_llm, "api_path", self._index.get("llm_api_path", "")),
                "llm_auth_env": _get_attr(config_llm, "auth_env", self._index.get("llm_auth_env", "")),
                "config_snapshot": str(self.snapshots_dir / "config.json"),
                "intent_snapshot": str(self.snapshots_dir / "intent.json"),
                "scope_snapshot": str(self.snapshots_dir / "scope.json"),
                "tools_snapshot": str(self.snapshots_dir / "tools.json"),
                "prompt_snapshot": str(self.snapshots_dir / "prompt.json"),
                "metadata_snapshot": str(self.snapshots_dir / "metadata.json"),
                "v2_agent_context_path": str(self.v2_agent_context_path),
                "v2_agent_context_snapshot": str(self.snapshots_dir / "v2-agent-context.json"),
                "v2_agent_context_fingerprint": str(self._index.get("v2_agent_context_fingerprint", "")),
                "tool_runtime_manifest_path": str(self.tool_runtime_manifest_path),
                "tool_runtime_manifest_snapshot": str(self.snapshots_dir / "tool-runtime-manifest.json"),
                "tool_runtime_manifest_hash": str(self._index.get("tool_runtime_manifest_hash", "")),
                "llm_usage_path": str(self.llm_usage_path),
                "llm_usage_totals": _usage_payload(self._index.get("llm_usage_totals")),
                "llm_budget": _dict_payload(self._index.get("llm_budget")),
                "llm_last_route": _dict_payload(self._index.get("llm_last_route")),
                "config_snapshot_sha256": snapshot_hashes.get("config.json", ""),
                "intent_snapshot_sha256": snapshot_hashes.get("intent.json", ""),
                "scope_snapshot_sha256": snapshot_hashes.get("scope.json", ""),
                "tools_snapshot_sha256": snapshot_hashes.get("tools.json", ""),
                "prompt_snapshot_sha256": snapshot_hashes.get("prompt.json", ""),
                "metadata_snapshot_sha256": metadata_sha,
                "snapshot_manifest": str(self.snapshot_manifest_path),
                "transcript_path": str(self.transcript_path),
                "recap_path": str(self.recap_path),
                "metasploit_path": str(self.metasploit_path),
                "kali_shell_path": str(self.kali_shell_path),
                "latest_recap_at": self._index.get("latest_recap_at", ""),
                "latest_recap_phase": self._index.get("latest_recap_phase", ""),
                "latest_recap_step_index": int(self._index.get("latest_recap_step_index", 0) or 0),
                "latest_metasploit_at": self._index.get("latest_metasploit_at", ""),
                "latest_metasploit_kind": self._index.get("latest_metasploit_kind", ""),
                "session_dir": str(self.session_dir),
                "resume_ready": False,
            }
        )
        self.record_event(
            "session_start",
            {
                "run_id": self.run_id,
                "config_snapshot": str(self.snapshots_dir / "config.json"),
                "intent_snapshot": str(self.snapshots_dir / "intent.json"),
                "scope_snapshot": str(self.snapshots_dir / "scope.json"),
                "tools_snapshot": str(self.snapshots_dir / "tools.json"),
                "prompt_snapshot": str(self.snapshots_dir / "prompt.json"),
                "metadata_snapshot": str(self.snapshots_dir / "metadata.json"),
            },
        )

    def record_event(self, event_type: str, payload: dict[str, Any]) -> Path:
        with self._lock:
            self._ensure_dirs()
            line = {
                "timestamp": utc_now(),
                "event_type": event_type,
                "payload": _jsonable(payload),
            }
            with self.transcript_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(line, ensure_ascii=False) + "\n")
            return self.transcript_path

    def write_recap(
        self,
        recap: dict[str, Any],
        *,
        phase: str,
        step_index: int,
        source: str = "runtime_context",
    ) -> Path:
        self._ensure_dirs()
        created_at = utc_now()
        payload = {
            "run_id": self.run_id,
            "created_at": created_at,
            "phase": phase,
            "step_index": int(step_index or 0),
            "source": source,
            "recap": _jsonable(recap),
        }
        self.recap_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        self.record_event(
            "session_recap",
            {
                "phase": phase,
                "step_index": int(step_index or 0),
                "source": source,
                "headline": str(recap.get("headline") or ""),
                "recap_path": str(self.recap_path),
            },
        )
        self._update_index(
            {
                **self._index,
                "updated_at": utc_now(),
                "recap_path": str(self.recap_path),
                "latest_recap_at": created_at,
                "latest_recap_phase": phase,
                "latest_recap_step_index": int(step_index or 0),
            }
        )
        return self.recap_path

    def write_context_snapshot(self, payload: dict[str, Any]) -> Path:
        self._ensure_dirs()
        snapshot = {
            "run_id": self.run_id,
            "created_at": utc_now(),
            **_jsonable(payload),
        }
        self.context_path.write_text(json.dumps(snapshot, ensure_ascii=False, indent=2), encoding="utf-8")
        self.record_event(
            "context_snapshot",
            {
                "phase": payload.get("phase"),
                "step_index": payload.get("step_index"),
                "llm_turn_count": payload.get("llm_turn_count"),
                "context_path": str(self.context_path),
                "context_budget": payload.get("context_budget"),
            },
        )
        self._update_index(
            {
                **self._index,
                "updated_at": utc_now(),
                "context_path": str(self.context_path),
                "latest_context_at": snapshot["created_at"],
                "latest_context_phase": str(payload.get("phase") or self._index.get("latest_context_phase", "")),
                "latest_context_step_index": int(payload.get("step_index", self._index.get("latest_context_step_index", 0)) or 0),
            }
        )
        return self.context_path

    def load_recap(self) -> dict[str, Any] | None:
        if not self.recap_path.exists():
            return None
        return json.loads(self.recap_path.read_text(encoding="utf-8"))

    def load_context_snapshot(self) -> dict[str, Any] | None:
        if not self.context_path.exists():
            return None
        return json.loads(self.context_path.read_text(encoding="utf-8"))

    def record_v2_agent_context(self, payload: dict[str, Any]) -> Path:
        self._ensure_dirs()
        context = {
            "run_id": self.run_id,
            "created_at": utc_now(),
            **_jsonable(payload),
        }
        self.v2_agent_context_path.write_text(json.dumps(context, ensure_ascii=False, indent=2), encoding="utf-8")
        snapshot_path = self.write_snapshot("v2-agent-context.json", context)
        fingerprint = str(context.get("context_fingerprint") or context.get("content_sha256") or "")
        self.record_event(
            "v2_agent_context",
            {
                "path": str(self.v2_agent_context_path),
                "snapshot": str(snapshot_path),
                "context_fingerprint": fingerprint,
                "engagement_id": str(context.get("engagement_id") or ""),
                "agent_role": str(context.get("agent_role") or ""),
                "current_phase": str(context.get("current_phase") or ""),
            },
        )
        self._update_index(
            {
                **self._index,
                "updated_at": utc_now(),
                "v2_agent_context_path": str(self.v2_agent_context_path),
                "v2_agent_context_snapshot": str(snapshot_path),
                "v2_agent_context_fingerprint": fingerprint,
                "v2_agent_context_engagement_id": str(context.get("engagement_id") or ""),
                "v2_agent_context_role": str(context.get("agent_role") or ""),
                "v2_agent_context_phase": str(context.get("current_phase") or ""),
            }
        )
        return self.v2_agent_context_path

    def load_v2_agent_context_snapshot(self) -> dict[str, Any] | None:
        for path in (self.v2_agent_context_path, self.snapshots_dir / "v2-agent-context.json"):
            if path.exists():
                return json.loads(path.read_text(encoding="utf-8"))
        return None

    def write_tool_runtime_manifest(self, payload: dict[str, Any]) -> Path:
        self._ensure_dirs()
        manifest = {
            "run_id": self.run_id,
            "created_at": utc_now(),
            **_jsonable(payload),
        }
        self.tool_runtime_manifest_path.write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        snapshot_path = self.write_snapshot("tool-runtime-manifest.json", manifest)
        manifest_hash = str(manifest.get("manifest_hash") or "")
        metrics = manifest.get("metrics") if isinstance(manifest.get("metrics"), dict) else {}
        self.record_event(
            "tool_runtime_manifest",
            {
                "path": str(self.tool_runtime_manifest_path),
                "snapshot": str(snapshot_path),
                "manifest_hash": manifest_hash,
                "phase": str(manifest.get("phase") or ""),
                "mode": str(manifest.get("mode") or ""),
                "runtime_model": str(manifest.get("runtime_model") or ""),
                "bootstrap_tool_count": int(metrics.get("bootstrap_tool_count") or 0),
                "registered_native_tool_count": int(metrics.get("registered_native_tool_count") or 0),
                "missing_native_tool_count": int(metrics.get("missing_native_tool_count") or 0),
                "external_mcp_tool_count": int(metrics.get("external_mcp_tool_count") or 0),
            },
        )
        self._update_index(
            {
                **self._index,
                "updated_at": utc_now(),
                "tool_runtime_manifest_path": str(self.tool_runtime_manifest_path),
                "tool_runtime_manifest_snapshot": str(snapshot_path),
                "tool_runtime_manifest_hash": manifest_hash,
                "tool_runtime_manifest_phase": str(manifest.get("phase") or ""),
                "tool_runtime_manifest_runtime_model": str(manifest.get("runtime_model") or ""),
            }
        )
        return self.tool_runtime_manifest_path

    def load_tool_runtime_manifest(self) -> dict[str, Any] | None:
        for path in (self.tool_runtime_manifest_path, self.snapshots_dir / "tool-runtime-manifest.json"):
            if path.exists():
                return json.loads(path.read_text(encoding="utf-8"))
        return None

    def write_metasploit_state(self, payload: dict[str, Any]) -> Path:
        self._ensure_dirs()
        state = {
            "run_id": self.run_id,
            "created_at": utc_now(),
            **_jsonable(payload),
        }
        self.metasploit_path.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
        self.record_event(
            "metasploit_state",
            {
                "kind": str(payload.get("kind") or ""),
                "workspace": str(payload.get("workspace") or ""),
                "path": str(self.metasploit_path),
            },
        )
        self._update_index(
            {
                **self._index,
                "updated_at": utc_now(),
                "metasploit_path": str(self.metasploit_path),
                "latest_metasploit_at": state["created_at"],
                "latest_metasploit_kind": str(payload.get("kind") or ""),
            }
        )
        return self.metasploit_path

    def load_metasploit_state(self) -> dict[str, Any] | None:
        if not self.metasploit_path.exists():
            return None
        return json.loads(self.metasploit_path.read_text(encoding="utf-8"))

    def write_kali_shell_state(self, payload: dict[str, Any]) -> Path:
        self._ensure_dirs()
        existing = self.load_kali_shell_state() or {"sessions": {}, "jobs": {}, "events": []}
        sessions = existing.get("sessions") if isinstance(existing.get("sessions"), dict) else {}
        jobs = existing.get("jobs") if isinstance(existing.get("jobs"), dict) else {}
        events = existing.get("events") if isinstance(existing.get("events"), list) else []
        session_id = str(payload.get("session_id") or "")
        job_id = str(payload.get("job_id") or "")
        if session_id:
            sessions[session_id] = {
                **(sessions.get(session_id) if isinstance(sessions.get(session_id), dict) else {}),
                **_jsonable(payload.get("session") if isinstance(payload.get("session"), dict) else {}),
                "session_id": session_id,
                "updated_at": utc_now(),
            }
        if job_id:
            jobs[job_id] = {
                **(jobs.get(job_id) if isinstance(jobs.get(job_id), dict) else {}),
                **_jsonable(payload.get("job") if isinstance(payload.get("job"), dict) else {}),
                "job_id": job_id,
                "session_id": session_id,
                "updated_at": utc_now(),
            }
        event = {
            "timestamp": utc_now(),
            "kind": str(payload.get("kind") or ""),
            "session_id": session_id,
            "job_id": job_id,
            "summary": str(payload.get("summary") or "")[:500],
        }
        events.append(event)
        state = {
            "run_id": self.run_id,
            "updated_at": utc_now(),
            "sessions": sessions,
            "jobs": jobs,
            "events": events[-200:],
        }
        self.kali_shell_path.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
        self.record_event(
            "kali_shell_state",
            {
                "kind": event["kind"],
                "session_id": session_id,
                "job_id": job_id,
                "path": str(self.kali_shell_path),
                "summary": event["summary"],
            },
        )
        self._update_index(
            {
                **self._index,
                "updated_at": utc_now(),
                "kali_shell_path": str(self.kali_shell_path),
                "latest_kali_shell_at": state["updated_at"],
                "latest_kali_shell_kind": event["kind"],
            }
        )
        return self.kali_shell_path

    def load_kali_shell_state(self) -> dict[str, Any] | None:
        if not self.kali_shell_path.exists():
            return None
        return json.loads(self.kali_shell_path.read_text(encoding="utf-8"))

    def load_llm_usage_snapshot(self) -> dict[str, Any] | None:
        if not self.llm_usage_path.exists():
            return None
        return json.loads(self.llm_usage_path.read_text(encoding="utf-8"))

    def _write_llm_usage_snapshot(
        self,
        *,
        source: str,
        phase: str,
        step_index: int,
        usage: dict[str, int],
        totals: dict[str, int],
        budget: dict[str, Any],
        route: dict[str, Any],
    ) -> Path:
        existing = self.load_llm_usage_snapshot() or {}
        records = existing.get("records") if isinstance(existing.get("records"), list) else []
        routes = existing.get("routes") if isinstance(existing.get("routes"), list) else []
        record = {
            "timestamp": utc_now(),
            "source": str(source or ""),
            "phase": str(phase or ""),
            "step_index": int(step_index or 0),
            "usage": _usage_payload(usage),
            "budget": _dict_payload(budget),
            "route": _dict_payload(route),
        }
        if record["usage"] or record["budget"] or record["route"]:
            records.append(record)
        if route:
            routes.append(
                {
                    "timestamp": record["timestamp"],
                    "source": str(source or ""),
                    "phase": str(phase or ""),
                    "step_index": int(step_index or 0),
                    **_dict_payload(route),
                }
            )
        snapshot = {
            "run_id": self.run_id,
            "updated_at": record["timestamp"],
            "totals": _usage_payload(totals),
            "budget": _dict_payload(budget) or _dict_payload(existing.get("budget")),
            "last_route": _dict_payload(route) or _dict_payload(existing.get("last_route")),
            "records": records[-300:],
            "routes": routes[-100:],
        }
        self.llm_usage_path.write_text(json.dumps(_jsonable(snapshot), ensure_ascii=False, indent=2), encoding="utf-8")
        return self.llm_usage_path

    def record_resume(self, checkpoint: dict[str, Any]) -> None:
        self._ensure_dirs()
        self.record_event(
            "resume",
            {
                "checkpoint_id": checkpoint.get("checkpoint_id"),
                "checkpoint_path": checkpoint.get("checkpoint_path"),
                "phase": checkpoint.get("phase"),
                "step_index": checkpoint.get("step_index"),
            },
        )
        self._update_index(
            {
                **self._index,
                "updated_at": utc_now(),
                "latest_checkpoint": checkpoint.get("checkpoint_path"),
                "latest_checkpoint_at": checkpoint.get("created_at"),
                "latest_phase": str(checkpoint.get("phase") or ""),
                "latest_step_index": int(checkpoint.get("step_index", 0)),
                "pending_actions": list(checkpoint.get("pending_actions", [])),
                "last_control_action": str(checkpoint.get("last_control_action", "")),
                "last_control_reason": str(checkpoint.get("last_control_reason", "")),
                "resume_ready": True,
            }
        )

    def record_resume_fork(
        self,
        *,
        source_run_id: str,
        source_checkpoint: dict[str, Any],
        reason: str = "non_latest_checkpoint_resume",
    ) -> None:
        self._ensure_dirs()
        payload = {
            "source_run_id": source_run_id,
            "source_checkpoint_id": source_checkpoint.get("checkpoint_id"),
            "source_checkpoint_path": source_checkpoint.get("checkpoint_path"),
            "source_phase": source_checkpoint.get("phase"),
            "source_step_index": source_checkpoint.get("step_index"),
            "source_created_at": source_checkpoint.get("created_at"),
            "reason": reason,
        }
        self.record_event("resume_fork", payload)
        self._update_index(
            {
                **self._index,
                "updated_at": utc_now(),
                "source_run_id": source_run_id,
                "source_checkpoint_id": str(source_checkpoint.get("checkpoint_id") or ""),
                "source_checkpoint_path": str(source_checkpoint.get("checkpoint_path") or ""),
                "source_checkpoint_at": str(source_checkpoint.get("created_at") or ""),
                "resume_fork_reason": reason,
                "resume_ready": True,
            }
        )

    def record_turn(self, payload: dict[str, Any]) -> Path:
        self._ensure_dirs()
        self.record_event("turn", payload)
        usage = _usage_payload(payload.get("llm_usage"))
        budget = _dict_payload(payload.get("llm_budget"))
        route = _dict_payload(payload.get("llm_route"))
        usage_totals = _merge_usage_totals(self._index.get("llm_usage_totals"), usage)
        if usage or budget or route:
            self._write_llm_usage_snapshot(
                source="turn",
                phase=str(payload.get("phase") or ""),
                step_index=int(payload.get("step_index", 0) or 0),
                usage=usage,
                totals=usage_totals,
                budget=budget,
                route=route,
            )
        self._update_index(
            {
                **self._index,
                "updated_at": utc_now(),
                "turn_count": int(self._index.get("turn_count", 0)) + 1,
                "llm_usage_totals": usage_totals,
                "llm_usage_path": str(self.llm_usage_path),
                "llm_budget": budget or _dict_payload(self._index.get("llm_budget")),
                "llm_last_route": route or _dict_payload(self._index.get("llm_last_route")),
                "latest_phase": str(payload.get("phase") or self._index.get("latest_phase", "")),
                "latest_step_index": int(payload.get("step_index", self._index.get("latest_step_index", 0)) or 0),
                "pending_actions": list(payload.get("pending_actions", self._index.get("pending_actions", []))),
                "last_control_action": str(payload.get("last_control_action", self._index.get("last_control_action", ""))),
                "last_control_reason": str(payload.get("last_control_reason", self._index.get("last_control_reason", ""))),
                "recommended_skills": list(payload.get("recommended_skills", self._index.get("recommended_skills", []))),
                "loaded_skills": list(payload.get("loaded_skills", self._index.get("loaded_skills", []))),
                "recommended_knowledge": list(payload.get("recommended_knowledge", self._index.get("recommended_knowledge", []))),
                "loaded_knowledge": list(payload.get("loaded_knowledge", self._index.get("loaded_knowledge", []))),
            }
        )
        return self.transcript_path

    def record_llm_usage(
        self,
        *,
        source: str,
        phase: str,
        step_index: int,
        usage: dict[str, int],
        budget: dict[str, Any] | None = None,
        route: dict[str, Any] | None = None,
    ) -> None:
        usage_payload = _usage_payload(usage)
        if not usage_payload:
            return
        budget_payload = _dict_payload(budget)
        route_payload = _dict_payload(route)
        totals = _merge_usage_totals(self._index.get("llm_usage_totals"), usage_payload)
        self.record_event(
            "llm_usage",
            {
                "source": source,
                "phase": phase,
                "step_index": int(step_index or 0),
                "usage": usage_payload,
                "budget": budget_payload,
                "route": route_payload,
            },
        )
        self._write_llm_usage_snapshot(
            source=source,
            phase=phase,
            step_index=step_index,
            usage=usage_payload,
            totals=totals,
            budget=budget_payload,
            route=route_payload,
        )
        self._update_index(
            {
                **self._index,
                "updated_at": utc_now(),
                "llm_usage_path": str(self.llm_usage_path),
                "llm_usage_totals": totals,
                "llm_budget": budget_payload or _dict_payload(self._index.get("llm_budget")),
                "llm_last_route": route_payload or _dict_payload(self._index.get("llm_last_route")),
            }
        )

    def write_checkpoint(self, payload: dict[str, Any]) -> Path:
        self._ensure_dirs()
        checkpoint_count = int(self._index.get("checkpoint_count", 0)) + 1
        checkpoint_name = f"checkpoint-{checkpoint_count:04d}.json"
        path = self.checkpoints_dir / checkpoint_name
        checkpoint_payload = {
            "checkpoint_id": checkpoint_name.removesuffix(".json"),
            "checkpoint_path": str(path),
            "run_id": self.run_id,
            "created_at": utc_now(),
            **_jsonable(payload),
        }
        path.write_text(json.dumps(checkpoint_payload, ensure_ascii=False, indent=2), encoding="utf-8")
        self.latest_checkpoint_path.write_text(
            json.dumps(
                {
                    "checkpoint_id": checkpoint_payload["checkpoint_id"],
                    "checkpoint_path": str(path),
                    "created_at": checkpoint_payload["created_at"],
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        self.record_event(
            "checkpoint",
            {
                "checkpoint_id": checkpoint_payload["checkpoint_id"],
                "checkpoint_path": str(path),
                "event": checkpoint_payload.get("event"),
                "phase": checkpoint_payload.get("phase"),
                "step_index": checkpoint_payload.get("step_index"),
                "pending_actions": checkpoint_payload.get("pending_actions", []),
            },
        )
        self._update_index(
            {
                **self._index,
                "updated_at": utc_now(),
                "checkpoint_count": checkpoint_count,
                "latest_checkpoint": str(path),
                "latest_checkpoint_at": checkpoint_payload["created_at"],
                "latest_phase": str(payload.get("phase") or self._index.get("latest_phase", "")),
                "latest_step_index": int(payload.get("step_index", self._index.get("latest_step_index", 0)) or 0),
                "pending_actions": list(payload.get("pending_actions", self._index.get("pending_actions", []))),
                "last_control_action": str(payload.get("last_control_action", self._index.get("last_control_action", ""))),
                "last_control_reason": str(payload.get("last_control_reason", self._index.get("last_control_reason", ""))),
                "recommended_skills": list(payload.get("recommended_skills", self._index.get("recommended_skills", []))),
                "loaded_skills": list(payload.get("loaded_skills", self._index.get("loaded_skills", []))),
                "recommended_knowledge": list(payload.get("recommended_knowledge", self._index.get("recommended_knowledge", []))),
                "loaded_knowledge": list(payload.get("loaded_knowledge", self._index.get("loaded_knowledge", []))),
                "resume_ready": True,
            }
        )
        return path

    def write_snapshot(self, name: str, payload: Any) -> Path:
        with self._lock:
            self._ensure_dirs()
            filename = name if name.endswith(".json") else f"{name}.json"
            path = self.snapshots_dir / filename
            path.write_text(json.dumps(_jsonable(payload), ensure_ascii=False, indent=2), encoding="utf-8")
            if filename != self.snapshot_manifest_path.name:
                self._update_snapshot_manifest(filename, path)
            return path

    def verify_snapshots(self) -> dict[str, Any]:
        if not self.snapshot_manifest_path.exists():
            return {"ok": False, "reason": "snapshot manifest missing", "files": []}
        manifest = json.loads(self.snapshot_manifest_path.read_text(encoding="utf-8"))
        files = []
        ok = True
        for item in manifest.get("files", []):
            path = Path(str(item.get("path") or ""))
            exists = path.exists()
            current_sha = _sha256_file(path) if exists else ""
            item_ok = exists and current_sha == item.get("sha256")
            ok = ok and item_ok
            files.append(
                {
                    **item,
                    "exists": exists,
                    "current_sha256": current_sha,
                    "ok": item_ok,
                }
            )
        return {"ok": ok, "files": files, "manifest_path": str(self.snapshot_manifest_path)}

    def load_snapshot(self, name: str) -> dict[str, Any] | None:
        filename = name if name.endswith(".json") else f"{name}.json"
        path = self.snapshots_dir / filename
        if not path.exists():
            return None
        return json.loads(path.read_text(encoding="utf-8"))

    def load_config_snapshot(self) -> dict[str, Any] | None:
        payload = self.load_snapshot("config")
        return payload if isinstance(payload, dict) else None

    def load_scope_snapshot(self) -> dict[str, Any] | None:
        payload = self.load_snapshot("scope")
        return payload if isinstance(payload, dict) else None

    def load_tools_snapshot(self) -> list[dict[str, Any]]:
        payload = self.load_snapshot("tools")
        if isinstance(payload, list):
            return [dict(item) for item in payload if isinstance(item, dict)]
        if isinstance(payload, dict) and isinstance(payload.get("tools"), list):
            return [dict(item) for item in payload["tools"] if isinstance(item, dict)]
        return []

    def load_runtime_snapshots(self) -> dict[str, Any]:
        return {
            "config": self.load_config_snapshot(),
            "intent": self.load_snapshot("intent"),
            "scope": self.load_scope_snapshot(),
            "tools": self.load_tools_snapshot(),
            "prompt": self.load_snapshot("prompt"),
            "metadata": self.load_snapshot("metadata"),
            "context": self.load_context_snapshot(),
        }

    def load_scope(self) -> Scope | None:
        payload = self.load_scope_snapshot()
        if not payload:
            return None
        return Scope(
            allowed_hosts=tuple(str(item) for item in payload.get("allowed_hosts", [])),
            denied_hosts=tuple(str(item) for item in payload.get("denied_hosts", [])),
            allow_subnet_targets=bool(payload.get("allow_subnet_targets", False)),
            max_hosts_per_run=int(payload.get("max_hosts_per_run", 1)),
        )

    def load_tool_registry(self) -> ToolRegistry | None:
        tools = self.load_tools_snapshot()
        if not tools:
            return None
        return ToolRegistry.from_serialized(tools)

    def list_checkpoint_summaries(self) -> list[dict[str, Any]]:
        summaries: list[dict[str, Any]] = []
        for path in self.list_checkpoints():
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                payload = {}
            summaries.append(
                {
                    "checkpoint_id": payload.get("checkpoint_id") or path.stem,
                    "checkpoint_path": str(path),
                    "event": payload.get("event", ""),
                    "phase": payload.get("phase", ""),
                    "step_index": int(payload.get("step_index", 0) or 0),
                    "llm_turn_count": int(payload.get("llm_turn_count", 0) or 0),
                    "created_at": payload.get("created_at", ""),
                    "pending_actions": list(payload.get("pending_actions", []))
                    if isinstance(payload.get("pending_actions"), list)
                    else [],
                }
            )
        return summaries

    def load_transcript(self) -> list[dict[str, Any]]:
        if not self.transcript_path.exists():
            return []
        entries: list[dict[str, Any]] = []
        for line in self.transcript_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            entries.append(json.loads(line))
        return entries

    def build_replay_summary(self, limit: int = 20) -> dict[str, Any]:
        limit = max(1, int(limit))
        transcript = self.load_transcript()
        session_index = self.load_session_index()
        llm_usage_snapshot = self.load_llm_usage_snapshot() or {}

        event_counts: Counter[str] = Counter()
        planned_tool_counts: Counter[str] = Counter()
        executed_tool_counts: Counter[str] = Counter()
        phase_sequence: list[str] = []
        turn_records: list[dict[str, Any]] = []
        turn_by_step: dict[int, dict[str, Any]] = {}
        checkpoint_records: list[dict[str, Any]] = []
        human_gate_records: list[dict[str, Any]] = []
        tool_feedback_records: list[dict[str, Any]] = []
        context_budget_records: list[dict[str, Any]] = []
        context_snapshot_records: list[dict[str, Any]] = []
        llm_usage_records: list[dict[str, Any]] = []
        llm_usage_totals: dict[str, int] = {}
        llm_route_records: list[dict[str, Any]] = []
        llm_budget_records: list[dict[str, Any]] = []
        recap_records: list[dict[str, Any]] = []
        metasploit_records: list[dict[str, Any]] = []
        skill_recommendation_records: list[dict[str, Any]] = []
        knowledge_recommendation_records: list[dict[str, Any]] = []
        resume_records: list[dict[str, Any]] = []
        control_records: list[dict[str, Any]] = []
        recent_events: list[dict[str, Any]] = []
        pending_llm_turns: dict[int, list[dict[str, Any]]] = {}
        last_context_budget: dict[str, Any] | None = None
        last_turn: dict[str, Any] | None = None
        first_timestamp = ""
        last_timestamp = ""

        for entry in transcript:
            timestamp = str(entry.get("timestamp") or "")
            if not first_timestamp:
                first_timestamp = timestamp
            last_timestamp = timestamp
            event_type = str(entry.get("event_type") or "unknown")
            event_counts[event_type] += 1

            summary = _summarize_transcript_entry(entry, limit=limit)
            recent_events.append(summary)

            payload = entry.get("payload")
            if not isinstance(payload, dict):
                payload = {}

            if event_type == "context_budget":
                budget_record = {"timestamp": timestamp, **_jsonable(payload)}
                context_budget_records.append(budget_record)
                last_context_budget = budget_record
                continue

            if event_type == "context_snapshot":
                context_snapshot_records.append({"timestamp": timestamp, **_jsonable(payload)})
                continue

            if event_type == "session_recap":
                recap_records.append({"timestamp": timestamp, **_jsonable(payload)})
                continue

            if event_type == "metasploit_state":
                metasploit_records.append({"timestamp": timestamp, **_jsonable(payload)})
                continue

            if event_type == "skill_recommendations":
                skill_recommendation = _summarize_skill_recommendation_event(payload, timestamp=timestamp, limit=limit)
                skill_recommendation_records.append(skill_recommendation)
                _attach_step_record(
                    turn_by_step=turn_by_step,
                    current_turn=last_turn,
                    step_index=payload.get("step_index"),
                    key="skill_recommendations",
                    value=skill_recommendation,
                )
                continue

            if event_type == "knowledge_recommendations":
                knowledge_recommendation = _summarize_knowledge_recommendation_event(payload, timestamp=timestamp, limit=limit)
                knowledge_recommendation_records.append(knowledge_recommendation)
                _attach_step_record(
                    turn_by_step=turn_by_step,
                    current_turn=last_turn,
                    step_index=payload.get("step_index"),
                    key="knowledge_recommendations",
                    value=knowledge_recommendation,
                )
                continue

            if event_type == "turn":
                turn = _summarize_turn_event(payload, timestamp=timestamp, context_budget=last_context_budget, limit=limit)
                usage = _usage_payload(payload.get("llm_usage"))
                if usage:
                    usage_record = {"timestamp": timestamp, "step_index": turn["step_index"], "phase": turn["phase"], **usage}
                    llm_usage_records.append(usage_record)
                    llm_usage_totals = _merge_usage_totals(llm_usage_totals, usage)
                    turn["llm_usage"] = usage
                pending_turns = pending_llm_turns.pop(turn["step_index"], [])
                if pending_turns:
                    turn["attachments"]["llm_turns"].extend(pending_turns)
                if turn["phase"] and (not phase_sequence or phase_sequence[-1] != turn["phase"]):
                    phase_sequence.append(turn["phase"])
                turn_records.append(turn)
                step_index = turn["step_index"]
                if isinstance(step_index, int):
                    turn_by_step[step_index] = turn
                last_turn = turn
                for call in turn["tool_calls"]:
                    tool_id = str(call.get("tool_id") or "")
                    if tool_id:
                        planned_tool_counts[tool_id] += 1
                continue

            if event_type == "llm_usage":
                usage = _usage_payload(payload.get("usage"))
                if usage:
                    usage_record = {
                        "timestamp": timestamp,
                        "source": str(payload.get("source") or ""),
                        "step_index": _coerce_int(payload.get("step_index")),
                        "phase": str(payload.get("phase") or ""),
                        **usage,
                    }
                    llm_usage_records.append(usage_record)
                    llm_usage_totals = _merge_usage_totals(llm_usage_totals, usage)
                budget = _dict_payload(payload.get("budget"))
                if budget:
                    llm_budget_records.append({"timestamp": timestamp, **budget})
                route = _dict_payload(payload.get("route"))
                if route:
                    llm_route_records.append({"timestamp": timestamp, **route})
                continue

            if event_type == "llm_provider_route_selected":
                selected_route = _dict_payload(payload.get("selected_route"))
                if selected_route:
                    llm_route_records.append(
                        {
                            "timestamp": timestamp,
                            "event_type": event_type,
                            "failures": list(payload.get("failures", [])) if isinstance(payload.get("failures"), list) else [],
                            **selected_route,
                        }
                    )
                continue

            if event_type == "llm_run_token_budget_deferred":
                feedback = _dict_payload(payload.get("feedback"))
                if feedback:
                    llm_budget_records.append({"timestamp": timestamp, "event_type": event_type, **feedback})
                continue

            if event_type == "tool_feedback":
                feedback = _summarize_tool_feedback_event(payload, timestamp=timestamp, limit=limit)
                tool_feedback_records.append(feedback)
                tool_id = str(feedback.get("tool_id") or "")
                if tool_id:
                    executed_tool_counts[tool_id] += 1
                _attach_step_record(
                    turn_by_step=turn_by_step,
                    current_turn=last_turn,
                    step_index=feedback.get("step_index"),
                    key="tool_feedback",
                    value=feedback,
                )
                continue

            if event_type == "checkpoint":
                checkpoint = _summarize_checkpoint_event(payload, timestamp=timestamp, context_budget=last_context_budget)
                checkpoint_records.append(checkpoint)
                _attach_step_record(
                    turn_by_step=turn_by_step,
                    current_turn=last_turn,
                    step_index=checkpoint.get("step_index"),
                    key="checkpoints",
                    value=checkpoint,
                )
                last_context_budget = None
                continue

            if event_type == "human_gate_recorded":
                gate = _summarize_human_gate_event(payload, timestamp=timestamp, limit=limit)
                human_gate_records.append(gate)
                _attach_step_record(
                    turn_by_step=turn_by_step,
                    current_turn=last_turn,
                    step_index=gate.get("step_index"),
                    key="human_gates",
                    value=gate,
                )
                continue

            if event_type == "resume":
                resume = _summarize_resume_event(payload, timestamp=timestamp)
                resume_records.append(resume)
                continue

            if event_type == "llm_control_message":
                control = _summarize_control_event(payload, timestamp=timestamp, limit=limit)
                control_records.append(control)
                _attach_step_record(
                    turn_by_step=turn_by_step,
                    current_turn=last_turn,
                    step_index=control.get("step_index"),
                    key="control_messages",
                    value=control,
                )
                continue

            if event_type == "critic_turn":
                critic = _summarize_critic_event(payload, timestamp=timestamp, limit=limit)
                _attach_step_record(
                    turn_by_step=turn_by_step,
                    current_turn=last_turn,
                    step_index=critic.get("step_index"),
                    key="critic_turns",
                    value=critic,
                )
                continue

            if event_type == "llm_turn":
                llm_turn = _summarize_llm_turn_event(payload, timestamp=timestamp, limit=limit)
                step_index = llm_turn.get("step_index")
                if isinstance(step_index, int):
                    pending_llm_turns.setdefault(step_index, []).append(llm_turn)
                continue

            if event_type == "llm_message":
                _attach_step_record(
                    turn_by_step=turn_by_step,
                    current_turn=last_turn,
                    step_index=None,
                    key="llm_messages",
                    value=_summarize_llm_message_event(payload, timestamp=timestamp, limit=limit),
                )

        turn_count = len(turn_records)
        checkpoint_count = len(checkpoint_records)
        human_gate_count = len(human_gate_records)
        tool_feedback_count = len(tool_feedback_records)
        resume_count = len(resume_records)
        latest_context_budget = context_budget_records[-1] if context_budget_records else None
        latest_context_snapshot = context_snapshot_records[-1] if context_snapshot_records else None

        return {
            "replay_version": 1,
            "run_id": self.run_id,
            "session_index": session_index,
            "transcript": {
                "event_count": len(transcript),
                "first_timestamp": first_timestamp,
                "last_timestamp": last_timestamp,
                "event_type_counts": _counter_rows(event_counts),
            },
            "flow": {
                "turn_count": turn_count,
                "checkpoint_count": checkpoint_count,
                "human_gate_count": human_gate_count,
                "tool_feedback_count": tool_feedback_count,
                "resume_count": resume_count,
                "phase_sequence": phase_sequence,
                "selected_target": session_index.get("selected_target", ""),
                "latest_phase": session_index.get("latest_phase", ""),
                "latest_step_index": int(session_index.get("latest_step_index", 0) or 0),
                "last_control_action": session_index.get("last_control_action", ""),
                "last_control_reason": session_index.get("last_control_reason", ""),
                "latest_checkpoint": session_index.get("latest_checkpoint", ""),
                "resume_ready": bool(session_index.get("resume_ready", False)),
                "pending_actions": list(session_index.get("pending_actions", [])) if isinstance(session_index.get("pending_actions"), list) else [],
            },
            "tool_usage": {
                "planned": _counter_rows(planned_tool_counts),
                "executed": _counter_rows(executed_tool_counts),
            },
            "llm_usage": {
                "totals": llm_usage_totals or _usage_payload(llm_usage_snapshot.get("totals")) or _usage_payload(session_index.get("llm_usage_totals")),
                "recent": llm_usage_records[-limit:],
                "count": len(llm_usage_records),
                "budget": _dict_payload(llm_usage_snapshot.get("budget")) or _dict_payload(session_index.get("llm_budget")),
                "routes": (
                    [
                        dict(item)
                        for item in llm_usage_snapshot.get("routes", [])
                        if isinstance(item, dict)
                    ][-limit:]
                    if isinstance(llm_usage_snapshot.get("routes"), list)
                    else llm_route_records[-limit:]
                ),
                "last_route": _dict_payload(llm_usage_snapshot.get("last_route")) or _dict_payload(session_index.get("llm_last_route")),
                "budget_events": llm_budget_records[-limit:],
                "path": str(self.llm_usage_path),
            },
            "context_budget": {
                "latest": latest_context_budget,
                "recent": context_budget_records[-limit:],
                "count": len(context_budget_records),
            },
            "context_snapshot": {
                "latest": latest_context_snapshot,
                "recent": context_snapshot_records[-limit:],
                "count": len(context_snapshot_records),
            },
            "runtime_recap": {
                "latest": self.load_recap(),
                "recent": recap_records[-limit:],
                "count": len(recap_records),
            },
            "metasploit": {
                "latest": self.load_metasploit_state(),
                "recent": metasploit_records[-limit:],
                "count": len(metasploit_records),
            },
            "kali_shell": self.load_kali_shell_state(),
            "skills": {
                "recommended": list(session_index.get("recommended_skills", []))
                if isinstance(session_index.get("recommended_skills"), list)
                else [],
                "loaded": list(session_index.get("loaded_skills", []))
                if isinstance(session_index.get("loaded_skills"), list)
                else [],
                "recent_recommendations": skill_recommendation_records[-limit:],
                "latest_recommendation": skill_recommendation_records[-1] if skill_recommendation_records else None,
                "recommendation_count": len(skill_recommendation_records),
            },
            "knowledge": {
                "recommended": list(session_index.get("recommended_knowledge", []))
                if isinstance(session_index.get("recommended_knowledge"), list)
                else [],
                "loaded": list(session_index.get("loaded_knowledge", []))
                if isinstance(session_index.get("loaded_knowledge"), list)
                else [],
                "recent_recommendations": knowledge_recommendation_records[-limit:],
                "latest_recommendation": knowledge_recommendation_records[-1] if knowledge_recommendation_records else None,
                "recommendation_count": len(knowledge_recommendation_records),
            },
            "recent_turns": turn_records[-limit:],
            "recent_checkpoints": checkpoint_records[-limit:],
            "recent_human_gates": human_gate_records[-limit:],
            "recent_tool_feedback": tool_feedback_records[-limit:],
            "recent_resumes": resume_records[-limit:],
            "recent_controls": control_records[-limit:],
            "recent_events": recent_events[-limit:],
            "latest_turn": turn_records[-1] if turn_records else None,
            "latest_checkpoint": checkpoint_records[-1] if checkpoint_records else None,
            "latest_human_gate": human_gate_records[-1] if human_gate_records else None,
            "latest_tool_feedback": tool_feedback_records[-1] if tool_feedback_records else None,
            "latest_control": control_records[-1] if control_records else None,
        }

    def replay_summary(self, limit: int = 20) -> dict[str, Any]:
        return self.build_replay_summary(limit=limit)

    def load_checkpoint(self, checkpoint: str | Path | None = None) -> dict[str, Any] | None:
        if checkpoint is None:
            return self.load_latest_checkpoint()
        path = Path(checkpoint)
        if not path.is_absolute():
            if path.name == "latest.json":
                path = self.latest_checkpoint_path
            elif path.suffix != ".json":
                path = self.checkpoints_dir / f"{path.name}.json"
            else:
                path = self.checkpoints_dir / path.name
        if not path.exists():
            return None
        return json.loads(path.read_text(encoding="utf-8"))

    def load_latest_checkpoint(self) -> dict[str, Any] | None:
        if self.latest_checkpoint_path.exists():
            latest = json.loads(self.latest_checkpoint_path.read_text(encoding="utf-8"))
            checkpoint_path = latest.get("checkpoint_path")
            if checkpoint_path and Path(checkpoint_path).exists():
                return json.loads(Path(checkpoint_path).read_text(encoding="utf-8"))

        checkpoints = sorted(self.checkpoints_dir.glob("checkpoint-*.json"))
        if not checkpoints:
            return None
        return json.loads(checkpoints[-1].read_text(encoding="utf-8"))

    def is_latest_checkpoint(self, checkpoint: str | Path | None = None) -> bool:
        selected = self.load_checkpoint(checkpoint)
        latest = self.load_latest_checkpoint()
        if not selected or not latest:
            return False
        selected_id = str(selected.get("checkpoint_id") or "")
        latest_id = str(latest.get("checkpoint_id") or "")
        if selected_id and latest_id:
            return selected_id == latest_id
        return _same_path(selected.get("checkpoint_path"), latest.get("checkpoint_path"))

    def load_session_index(self) -> dict[str, Any]:
        return dict(self._index)

    def list_checkpoints(self) -> list[Path]:
        return sorted(self.checkpoints_dir.glob("checkpoint-*.json"))

    def has_session_data(self) -> bool:
        return self.session_path.exists() or self.latest_checkpoint_path.exists() or self.transcript_path.exists()

    def _load_index(self) -> dict[str, Any]:
        if not self.session_path.exists():
            return {
                "run_id": self.run_id,
                "created_at": "",
                "updated_at": "",
                "turn_count": 0,
                "checkpoint_count": 0,
                "latest_checkpoint": "",
                "latest_checkpoint_at": "",
                "latest_phase": "",
                "latest_step_index": 0,
                "mode": "",
                "planner": "",
                "target_input_type": "",
                "selected_target": "",
                "pending_actions": [],
                "last_control_action": "",
                "last_control_reason": "",
                "recommended_skills": [],
                "loaded_skills": [],
                "recommended_knowledge": [],
                "loaded_knowledge": [],
                "context_path": str(self.context_path),
                "latest_context_at": "",
                "latest_context_phase": "",
                "latest_context_step_index": 0,
                "llm_provider": "",
                "llm_model": "",
                "llm_base_url": "",
                "llm_api_path": "",
                "llm_auth_env": "",
                "llm_usage_path": str(self.llm_usage_path),
                "llm_usage_totals": {},
                "llm_budget": {},
                "llm_last_route": {},
                "recap_path": "",
                "latest_recap_at": "",
                "latest_recap_phase": "",
                "latest_recap_step_index": 0,
                "context_path": str(self.context_path),
                "latest_context_at": "",
                "latest_context_phase": "",
                "latest_context_step_index": 0,
                "metasploit_path": str(self.metasploit_path),
                "latest_metasploit_at": "",
                "latest_metasploit_kind": "",
                "config_snapshot_sha256": "",
                "intent_snapshot_sha256": "",
                "scope_snapshot_sha256": "",
                "tools_snapshot_sha256": "",
                "prompt_snapshot_sha256": "",
                "metadata_snapshot_sha256": "",
                "source_run_id": "",
                "source_checkpoint_id": "",
                "source_checkpoint_path": "",
                "source_checkpoint_at": "",
                "resume_fork_reason": "",
                "resume_ready": False,
            }
        return json.loads(self.session_path.read_text(encoding="utf-8"))

    def _update_index(self, payload: dict[str, Any]) -> None:
        with self._lock:
            self._index = payload
            self._ensure_dirs()
            self.session_path.write_text(json.dumps(_jsonable(payload), ensure_ascii=False, indent=2), encoding="utf-8")

    def _ensure_dirs(self) -> None:
        with self._lock:
            self.session_dir.mkdir(parents=True, exist_ok=True)
            self.checkpoints_dir.mkdir(parents=True, exist_ok=True)
            self.snapshots_dir.mkdir(parents=True, exist_ok=True)

    def _update_snapshot_manifest(self, filename: str, path: Path) -> None:
        manifest = {"files": []}
        if self.snapshot_manifest_path.exists():
            manifest = json.loads(self.snapshot_manifest_path.read_text(encoding="utf-8"))
        files = [item for item in manifest.get("files", []) if item.get("name") != filename]
        files.append(
            {
                "name": filename,
                "path": str(path),
                "sha256": _sha256_file(path),
                "bytes": path.stat().st_size,
                "updated_at": utc_now(),
            }
        )
        files.sort(key=lambda item: str(item.get("name", "")))
        self.snapshot_manifest_path.write_text(
            json.dumps({"files": files}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def _snapshot_hash_map(self) -> dict[str, str]:
        if not self.snapshot_manifest_path.exists():
            return {}
        manifest = json.loads(self.snapshot_manifest_path.read_text(encoding="utf-8"))
        hashes: dict[str, str] = {}
        for item in manifest.get("files", []):
            name = str(item.get("name") or "").strip()
            sha = str(item.get("sha256") or "").strip()
            if name:
                hashes[name] = sha
        return hashes


def _get_attr(value: Any, name: str, default: Any) -> Any:
    if value is None:
        return default
    if isinstance(value, dict):
        return value.get(name, default)
    return getattr(value, name, default)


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
    if hasattr(value, "value") and isinstance(getattr(value, "value"), str):
        return getattr(value, "value")
    return value


def _sha256_file(path: Path) -> str:
    return sha256(path.read_bytes()).hexdigest()


def _counter_rows(counter: Counter[str]) -> list[dict[str, Any]]:
    return [
        {"item": item, "count": count}
        for item, count in sorted(counter.items(), key=lambda pair: (-pair[1], pair[0]))
    ]


def _attach_step_record(
    *,
    turn_by_step: dict[int, dict[str, Any]],
    current_turn: dict[str, Any] | None,
    step_index: Any,
    key: str,
    value: dict[str, Any],
) -> None:
    turn = _turn_for_step(turn_by_step, step_index, current_turn)
    if turn is None:
        return
    attachments = turn.setdefault("attachments", {})
    bucket = attachments.setdefault(key, [])
    if isinstance(bucket, list):
        bucket.append(value)


def _turn_for_step(
    turn_by_step: dict[int, dict[str, Any]],
    step_index: Any,
    current_turn: dict[str, Any] | None,
) -> dict[str, Any] | None:
    coerced = _coerce_int(step_index)
    if coerced is not None and coerced in turn_by_step:
        return turn_by_step[coerced]
    return current_turn


def _summarize_transcript_entry(entry: dict[str, Any], *, limit: int) -> dict[str, Any]:
    timestamp = str(entry.get("timestamp") or "")
    event_type = str(entry.get("event_type") or "unknown")
    payload = entry.get("payload")
    if not isinstance(payload, dict):
        payload = {}
    step_index = _coerce_int(payload.get("step_index"))
    phase = str(payload.get("phase") or "")

    if event_type == "session_start":
        summary = "session start"
    elif event_type == "run_started":
        summary = "run started"
    elif event_type == "run_completed":
        summary = "run completed"
    elif event_type == "context_budget":
        summary = _context_budget_summary(payload)
    elif event_type == "session_recap":
        summary = _session_recap_summary(payload)
        step_index = _coerce_int(payload.get("step_index"))
        phase = str(payload.get("phase") or "")
    elif event_type == "turn":
        turn = _summarize_turn_event(payload, timestamp=timestamp, context_budget=None, limit=limit)
        summary = turn["summary"]
        step_index = turn["step_index"]
        phase = turn["phase"]
    elif event_type == "tool_feedback":
        feedback = _summarize_tool_feedback_event(payload, timestamp=timestamp, limit=limit)
        summary = feedback["summary"]
        step_index = feedback["step_index"]
        phase = feedback["phase"]
    elif event_type == "checkpoint":
        checkpoint = _summarize_checkpoint_event(payload, timestamp=timestamp, context_budget=None)
        summary = checkpoint["summary"]
        step_index = checkpoint["step_index"]
        phase = checkpoint["phase"]
    elif event_type == "human_gate_recorded":
        gate = _summarize_human_gate_event(payload, timestamp=timestamp, limit=limit)
        summary = gate["summary"]
        step_index = gate["step_index"]
        phase = gate["phase"]
    elif event_type == "skill_recommendations":
        recommendation = _summarize_skill_recommendation_event(payload, timestamp=timestamp, limit=limit)
        summary = recommendation["summary"]
        step_index = recommendation["step_index"]
        phase = recommendation["phase"]
    elif event_type == "resume":
        resume = _summarize_resume_event(payload, timestamp=timestamp)
        summary = resume["summary"]
        step_index = resume["step_index"]
        phase = resume["phase"]
    elif event_type == "llm_control_message":
        control = _summarize_control_event(payload, timestamp=timestamp, limit=limit)
        summary = control["summary"]
        phase = control["phase"]
        step_index = control["step_index"]
    elif event_type == "critic_turn":
        critic = _summarize_critic_event(payload, timestamp=timestamp, limit=limit)
        summary = critic["summary"]
        phase = critic["phase"]
        step_index = critic["step_index"]
    elif event_type == "llm_turn":
        llm_turn = _summarize_llm_turn_event(payload, timestamp=timestamp, limit=limit)
        summary = llm_turn["summary"]
        phase = llm_turn["phase"]
        step_index = llm_turn["step_index"]
    elif event_type == "llm_message":
        llm_message = _summarize_llm_message_event(payload, timestamp=timestamp, limit=limit)
        summary = llm_message["summary"]
    else:
        summary = _preview_text(json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str), limit=limit)

    return {
        "timestamp": timestamp,
        "event_type": event_type,
        "step_index": step_index,
        "phase": phase,
        "summary": summary,
    }


def _summarize_turn_event(
    payload: dict[str, Any],
    *,
    timestamp: str,
    context_budget: dict[str, Any] | None,
    limit: int,
) -> dict[str, Any]:
    step_index = _coerce_int(payload.get("step_index")) or 0
    phase = str(payload.get("phase") or "")
    messages = payload.get("messages") if isinstance(payload.get("messages"), dict) else {}
    user_message = messages.get("user") if isinstance(messages.get("user"), dict) else {}
    assistant_message = messages.get("assistant") if isinstance(messages.get("assistant"), dict) else {}
    decision_context = payload.get("decision_context") if isinstance(payload.get("decision_context"), dict) else {}
    user_payload = _maybe_json(user_message.get("content"))
    phase_guidance = ""
    if isinstance(user_payload, dict):
        phase_guidance = str(user_payload.get("phase_guidance") or "")
    elif user_message:
        phase_guidance = _preview_text(str(user_message.get("content") or ""), limit=limit)
    context_summary = _summarize_decision_context(decision_context, limit=limit)
    tool_calls = [_summarize_tool_call(call, limit=limit) for call in _ensure_list(payload.get("tool_calls"))]
    assistant_summary = _summarize_assistant_message(assistant_message, limit=limit)
    summary_bits = [
        f"step {step_index}",
        f"phase={phase or 'unknown'}",
        f"tools={_join_tool_ids(tool_calls) or 'none'}",
    ]
    if assistant_summary.get("kind") == "control":
        action = str(assistant_summary.get("action") or "")
        if action:
            summary_bits.append(f"control={action}")
    elif assistant_summary.get("kind") == "tool_calls":
        summary_bits.append(f"assistant={assistant_summary.get('tool_call_count', 0)} tool call(s)")
    elif assistant_summary.get("content_preview"):
        summary_bits.append(f"assistant={assistant_summary['content_preview']}")

    turn = {
        "timestamp": timestamp,
        "step_index": step_index,
        "phase": phase,
        "phase_guidance": phase_guidance,
        "context_budget": context_budget,
        "decision_context": context_summary,
        "available_tool_ids": list(payload.get("available_tool_ids", [])),
        "tool_calls": tool_calls,
        "messages": {
            "user": _summarize_user_message(user_message, decision_context, limit=limit),
            "assistant": assistant_summary,
        },
        "pending_actions": list(payload.get("pending_actions", [])),
        "last_control_action": str(payload.get("last_control_action", "")),
        "last_control_reason": str(payload.get("last_control_reason", "")),
        "attachments": {
            "tool_feedback": [],
            "checkpoints": [],
            "human_gates": [],
            "critic_turns": [],
            "control_messages": [],
            "llm_turns": [],
            "llm_messages": [],
            "skill_recommendations": [],
        },
    }
    turn["summary"] = "; ".join(summary_bits)
    return turn


def _summarize_tool_feedback_event(payload: dict[str, Any], *, timestamp: str, limit: int) -> dict[str, Any]:
    tool_call = payload.get("tool_call") if isinstance(payload.get("tool_call"), dict) else {}
    feedback = payload.get("feedback") if isinstance(payload.get("feedback"), dict) else {}
    tool_id = str(feedback.get("tool_id") or _tool_call_name(tool_call) or "")
    status = str(feedback.get("status") or "")
    summary = _preview_text(str(feedback.get("summary") or ""), limit=limit * 2)
    record = {
        "timestamp": timestamp,
        "step_index": _coerce_int(payload.get("step_index")),
        "phase": str(payload.get("phase") or ""),
        "tool_id": tool_id,
        "status": status,
        "failure_category": str(feedback.get("failure_category") or ""),
        "returncode": feedback.get("returncode"),
        "command": _normalize_command(feedback.get("command")),
        "summary": summary,
        "tool_call": _summarize_tool_call(tool_call, limit=limit),
        "feedback": {
            "artifact_paths": list(feedback.get("artifact_paths") or []),
            "parsed_findings": list(feedback.get("parsed_findings") or [])[:limit],
        },
    }
    record["summary"] = f"{tool_id or 'tool'} {status or 'unknown'}: {summary}" if summary else f"{tool_id or 'tool'} {status or 'unknown'}"
    return record


def _summarize_checkpoint_event(
    payload: dict[str, Any],
    *,
    timestamp: str,
    context_budget: dict[str, Any] | None,
) -> dict[str, Any]:
    checkpoint_id = str(payload.get("checkpoint_id") or "")
    phase = str(payload.get("phase") or "")
    step_index = _coerce_int(payload.get("step_index"))
    pending_actions = list(payload.get("pending_actions") or [])
    record = {
        "timestamp": timestamp,
        "checkpoint_id": checkpoint_id,
        "checkpoint_path": str(payload.get("checkpoint_path") or ""),
        "phase": phase,
        "step_index": step_index,
        "event": str(payload.get("event") or ""),
        "pending_actions": pending_actions,
        "context_budget": context_budget,
    }
    record["summary"] = f"{checkpoint_id or 'checkpoint'} phase={phase or 'unknown'} step={step_index if step_index is not None else '?'}"
    return record


def _summarize_human_gate_event(payload: dict[str, Any], *, timestamp: str, limit: int) -> dict[str, Any]:
    gate = payload.get("gate") if isinstance(payload.get("gate"), dict) else payload
    tool_id = str(gate.get("tool_id") or "")
    action = str(gate.get("action") or "")
    phase = str(gate.get("phase") or "")
    risk_level = str(gate.get("risk_level") or "")
    reason = _preview_text(str(gate.get("reason") or ""), limit=limit)
    record = {
        "timestamp": timestamp,
        "step_index": _coerce_int(gate.get("step_index")),
        "phase": phase,
        "action": action,
        "tool_id": tool_id,
        "mode": str(gate.get("mode") or ""),
        "target": str(gate.get("target") or ""),
        "risk_level": risk_level,
        "reason": reason,
        "confirmed": bool(gate.get("confirmed", False)),
    }
    record["summary"] = f"{tool_id or action or 'gate'} confirmed={record['confirmed']} risk={risk_level or 'unknown'}"
    return record


def _summarize_skill_recommendation_event(payload: dict[str, Any], *, timestamp: str, limit: int) -> dict[str, Any]:
    recommendations = payload.get("recommendations") if isinstance(payload.get("recommendations"), list) else []
    top_skill = str(payload.get("top_skill") or "")
    if not top_skill and recommendations and isinstance(recommendations[0], dict):
        top_skill = str(recommendations[0].get("name") or "")
    record = {
        "timestamp": timestamp,
        "step_index": _coerce_int(payload.get("step_index")),
        "phase": str(payload.get("phase") or ""),
        "reason": str(payload.get("reason") or ""),
        "query": _preview_text(str(payload.get("query") or ""), limit=limit),
        "skills_root": str(payload.get("skills_root") or ""),
        "count": int(payload.get("count") or len(recommendations)),
        "top_skill": top_skill,
        "recommendations": [
            {
                "name": str(item.get("name") or ""),
                "score": int(item.get("score") or 0),
                "source_run_id": str(item.get("source_run_id") or ""),
                "summary": _preview_text(str(item.get("summary") or ""), limit=limit),
            }
            for item in recommendations[:limit]
            if isinstance(item, dict)
        ],
    }
    record["summary"] = f"skill recommendations count={record['count']} top={top_skill or 'none'} reason={record['reason'] or 'runtime'}"
    return record


def _summarize_knowledge_recommendation_event(payload: dict[str, Any], *, timestamp: str, limit: int) -> dict[str, Any]:
    recommendations = payload.get("recommendations") if isinstance(payload.get("recommendations"), list) else []
    top_source_id = str(payload.get("top_source_id") or "")
    if not top_source_id and recommendations and isinstance(recommendations[0], dict):
        top_source_id = str(recommendations[0].get("source_id") or "")
    record = {
        "timestamp": timestamp,
        "step_index": _coerce_int(payload.get("step_index")),
        "phase": str(payload.get("phase") or ""),
        "reason": str(payload.get("reason") or ""),
        "top_source_id": top_source_id,
        "count": int(payload.get("count") or len(recommendations)),
        "recommendations": [
            {
                "source_id": str(item.get("source_id") or ""),
                "title": str(item.get("title") or ""),
                "score": float(item.get("score") or 0),
                "trust_level": str(item.get("trust_level") or ""),
                "ttl_state": str(item.get("ttl_state") or ""),
                "summary": _preview_text(str(item.get("summary") or ""), limit=limit),
            }
            for item in recommendations[:limit]
            if isinstance(item, dict)
        ],
    }
    record["summary"] = f"knowledge recommendations count={record['count']} top={top_source_id or 'none'} reason={record['reason'] or 'runtime'}"
    return record


def _summarize_resume_event(payload: dict[str, Any], *, timestamp: str) -> dict[str, Any]:
    checkpoint_id = str(payload.get("checkpoint_id") or "")
    phase = str(payload.get("phase") or "")
    step_index = _coerce_int(payload.get("step_index"))
    record = {
        "timestamp": timestamp,
        "checkpoint_id": checkpoint_id,
        "checkpoint_path": str(payload.get("checkpoint_path") or ""),
        "phase": phase,
        "step_index": step_index,
    }
    record["summary"] = f"resume from {checkpoint_id or 'checkpoint'} phase={phase or 'unknown'} step={step_index if step_index is not None else '?'}"
    return record


def _summarize_control_event(payload: dict[str, Any], *, timestamp: str, limit: int) -> dict[str, Any]:
    content = str(payload.get("content") or "").strip()
    parsed = _maybe_json(content)
    action = ""
    reason = ""
    next_phase = ""
    if isinstance(parsed, dict):
        action = str(parsed.get("action") or "")
        reason = str(parsed.get("reason") or "")
        next_phase = str(parsed.get("next_phase") or "")
    record = {
        "timestamp": timestamp,
        "phase": str(payload.get("phase") or ""),
        "step_index": _coerce_int(payload.get("step_index")),
        "action": action,
        "reason": _preview_text(reason or content, limit=limit),
        "next_phase": next_phase,
        "content_preview": _preview_text(content, limit=limit),
    }
    record["summary"] = f"action={action or 'unknown'} reason={record['reason']}"
    if next_phase:
        record["summary"] += f" next_phase={next_phase}"
    return record


def _summarize_critic_event(payload: dict[str, Any], *, timestamp: str, limit: int) -> dict[str, Any]:
    assessment = payload.get("assessment") if isinstance(payload.get("assessment"), dict) else {}
    message = payload.get("message") if isinstance(payload.get("message"), dict) else {}
    message_summary = _summarize_assistant_message(message, limit=limit)
    action = str(assessment.get("suggested_action") or message_summary.get("action") or "")
    reason = str(assessment.get("reason") or message_summary.get("reason") or "")
    record = {
        "timestamp": timestamp,
        "phase": str(payload.get("phase") or ""),
        "step_index": _coerce_int(payload.get("step_index")),
        "assessment": _jsonable(assessment),
        "message": message_summary,
        "tool_call_count": int(payload.get("tool_call_count", 0) or 0),
        "action": action,
        "reason": _preview_text(reason, limit=limit),
    }
    record["summary"] = f"critic action={action or 'unknown'} reason={record['reason']}"
    return record


def _summarize_llm_turn_event(payload: dict[str, Any], *, timestamp: str, limit: int) -> dict[str, Any]:
    message = payload.get("message") if isinstance(payload.get("message"), dict) else {}
    assistant_summary = _summarize_assistant_message(message, limit=limit)
    record = {
        "timestamp": timestamp,
        "phase": str(payload.get("phase") or ""),
        "step_index": _coerce_int(payload.get("step")),
        "tool_call_count": int(payload.get("tool_call_count", 0) or 0),
        "message": assistant_summary,
    }
    record["summary"] = f"llm turn phase={record['phase'] or 'unknown'} tool_calls={record['tool_call_count']}"
    return record


def _summarize_llm_message_event(payload: dict[str, Any], *, timestamp: str, limit: int) -> dict[str, Any]:
    message = payload.get("message") if isinstance(payload.get("message"), dict) else {}
    assistant_summary = _summarize_assistant_message(message, limit=limit)
    record = {
        "timestamp": timestamp,
        "message": assistant_summary,
    }
    record["summary"] = f"llm message {assistant_summary.get('kind', 'message')}"
    return record


def _summarize_decision_context(decision_context: dict[str, Any], *, limit: int) -> dict[str, Any]:
    working_window = (
        decision_context.get("working_window")
        if isinstance(decision_context.get("working_window"), dict)
        else decision_context
    )
    session_recap = decision_context.get("session_recap") if isinstance(decision_context.get("session_recap"), dict) else {}
    run = working_window.get("run") if isinstance(working_window.get("run"), dict) else {}
    compact = working_window.get("compact_summary") if isinstance(working_window.get("compact_summary"), dict) else {}
    attack_chain = working_window.get("attack_chain") if isinstance(working_window.get("attack_chain"), dict) else {}
    budget = decision_context.get("context_budget") if isinstance(decision_context.get("context_budget"), dict) else {}
    available_tools = working_window.get("available_tools") if isinstance(working_window.get("available_tools"), list) else []
    session = session_recap.get("session") if isinstance(session_recap.get("session"), dict) else {}
    return {
        "kind": str(decision_context.get("kind") or "legacy_decision_context"),
        "goal": str(run.get("goal") or ""),
        "phase": str(run.get("phase") or ""),
        "selected_target": str(run.get("selected_target") or ""),
        "target_input_type": str(run.get("target_input_type") or ""),
        "step_index": _coerce_int(run.get("step_index")),
        "tool_exec_count": _coerce_int(run.get("tool_exec_count")),
        "open_service_count": _coerce_int(compact.get("open_service_count")),
        "candidate_count": _coerce_int(compact.get("candidate_count")),
        "hypothesis_count": _coerce_int(compact.get("hypothesis_count")),
        "available_tool_ids": [str(tool.get("id") or "") for tool in available_tools[:limit] if isinstance(tool, dict)],
        "next_actions": [str(action) for action in list(compact.get("next_actions", []))[:limit]],
        "available_next_phases": [str(phase) for phase in list(attack_chain.get("available_next_phases", []))[:limit]],
        "success_levels": _jsonable(attack_chain.get("success_levels", {})),
        "session_recap": {
            "headline": str(session_recap.get("headline") or ""),
            "turn_count": _coerce_int(session.get("turn_count")),
            "checkpoint_count": _coerce_int(session.get("checkpoint_count")),
            "resume_ready": bool(session.get("resume_ready", False)),
        },
        "context_budget": _jsonable(budget),
    }


def _summarize_assistant_message(message: dict[str, Any], *, limit: int) -> dict[str, Any]:
    content = str(message.get("content") or "").strip()
    tool_calls = message.get("tool_calls") if isinstance(message.get("tool_calls"), list) else []
    if tool_calls:
        call_summaries = [_summarize_tool_call(call, limit=limit) for call in tool_calls]
        return {
            "kind": "tool_calls",
            "tool_call_count": len(call_summaries),
            "tool_calls": call_summaries,
            "content_preview": _preview_text(content, limit=limit),
        }

    parsed = _maybe_json(content)
    if isinstance(parsed, dict) and "action" in parsed:
        return {
            "kind": "control",
            "action": str(parsed.get("action") or ""),
            "reason": str(parsed.get("reason") or ""),
            "next_phase": str(parsed.get("next_phase") or ""),
            "content_preview": _preview_text(content, limit=limit),
        }

    return {
        "kind": "message",
        "content_preview": _preview_text(content, limit=limit),
    }


def _summarize_user_message(message: dict[str, Any], decision_context: dict[str, Any], *, limit: int) -> dict[str, Any]:
    content = str(message.get("content") or "").strip()
    parsed = _maybe_json(content)
    phase_guidance = ""
    if isinstance(parsed, dict):
        phase_guidance = str(parsed.get("phase_guidance") or "")
    return {
        "content_preview": _preview_text(content, limit=limit),
        "phase_guidance": phase_guidance,
        "decision_context": _summarize_decision_context(decision_context, limit=limit),
    }


def _summarize_tool_call(raw_tool_call: Any, *, limit: int) -> dict[str, Any]:
    if not isinstance(raw_tool_call, dict):
        return {
            "tool_id": "",
            "reason": "",
            "arguments": {"raw": _preview_text(str(raw_tool_call), limit=limit)},
        }
    function = raw_tool_call.get("function") if isinstance(raw_tool_call.get("function"), dict) else {}
    tool_id = str(function.get("name") or raw_tool_call.get("tool_id") or raw_tool_call.get("name") or "")
    raw_arguments = function.get("arguments")
    arguments = _normalize_arguments(raw_arguments, limit=limit)
    reason = ""
    if isinstance(arguments, dict):
        reason = str(arguments.pop("reason", "") or "")
    return {
        "id": str(raw_tool_call.get("id") or ""),
        "tool_id": tool_id,
        "reason": reason,
        "arguments": arguments,
    }


def _normalize_arguments(raw_arguments: Any, *, limit: int) -> dict[str, Any]:
    if isinstance(raw_arguments, dict):
        return _jsonable(raw_arguments)
    if isinstance(raw_arguments, str):
        parsed = _maybe_json(raw_arguments)
        if isinstance(parsed, dict):
            return _jsonable(parsed)
        return {"raw": _preview_text(raw_arguments, limit=limit)}
    if raw_arguments is None:
        return {}
    return {"raw": _preview_text(str(raw_arguments), limit=limit)}


def _context_budget_summary(payload: dict[str, Any]) -> str:
    before = payload.get("estimated_tokens_before")
    after = payload.get("estimated_tokens_after")
    budget = payload.get("token_budget")
    strategy = str(payload.get("strategy") or "budget")
    trims = payload.get("trims_applied") or []
    trim_text = ",".join(str(item) for item in trims) if isinstance(trims, list) else str(trims)
    return f"{strategy}: {before} -> {after} / {budget} tokens trims={trim_text or 'none'}"


def _session_recap_summary(payload: dict[str, Any]) -> str:
    headline = str(payload.get("headline") or "").strip()
    phase = str(payload.get("phase") or "unknown")
    step_index = _coerce_int(payload.get("step_index"))
    if headline:
        return f"session recap phase={phase} step={step_index if step_index is not None else '?'} {headline}"
    return f"session recap phase={phase} step={step_index if step_index is not None else '?'}"


def _preview_text(value: str, *, limit: int) -> str:
    text = " ".join(str(value).split())
    if len(text) <= limit:
        return text
    if limit <= 3:
        return text[:limit]
    return text[: limit - 3] + "..."


def _maybe_json(value: Any) -> Any:
    if isinstance(value, (dict, list)):
        return value
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def _ensure_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    if value is None:
        return []
    if isinstance(value, tuple):
        return list(value)
    return [value]


def _join_tool_ids(tool_calls: list[dict[str, Any]]) -> str:
    tool_ids = [str(call.get("tool_id") or "") for call in tool_calls if str(call.get("tool_id") or "")]
    return ", ".join(tool_ids)


def _tool_call_name(raw_tool_call: Any) -> str:
    if not isinstance(raw_tool_call, dict):
        return ""
    function = raw_tool_call.get("function") if isinstance(raw_tool_call.get("function"), dict) else {}
    return str(function.get("name") or raw_tool_call.get("tool_id") or raw_tool_call.get("name") or "")


def _normalize_command(command: Any) -> list[str]:
    if isinstance(command, list):
        return [str(item) for item in command]
    if isinstance(command, tuple):
        return [str(item) for item in command]
    if command is None:
        return []
    return [str(command)]


def _same_path(left: Any, right: Any) -> bool:
    if not left or not right:
        return False
    try:
        return Path(str(left)).resolve() == Path(str(right)).resolve()
    except OSError:
        return str(left) == str(right)


def _usage_payload(value: Any) -> dict[str, int]:
    if not isinstance(value, dict):
        return {}
    payload: dict[str, int] = {}
    for key, item in value.items():
        if isinstance(item, bool):
            continue
        try:
            number = int(item)
        except (TypeError, ValueError):
            continue
        payload[str(key)] = number
    return payload


def _dict_payload(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, dict) else {}


def _merge_usage_totals(existing: Any, usage: dict[str, int]) -> dict[str, int]:
    totals = _usage_payload(existing)
    for key, value in usage.items():
        totals[key] = int(totals.get(key, 0)) + int(value)
    return totals


def _coerce_int(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    try:
        return int(value)
    except (TypeError, ValueError):
        return None
