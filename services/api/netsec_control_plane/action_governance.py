"""Action governance: destructive index, compensation plans and rollback audit.

Not every tool call has the same blast radius.  The platform classifies each
proposed action on a 0-4 destructive scale, records a compensation plan for
state-changing actions, and keeps a durable rollback audit trail so operators
can see side effects before execution and undo them afterwards.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, ValidationError


ACTION_GOVERNANCE_SCHEMA_VERSION = "netsec.action_governance/1"

ActionStatus = Literal["registered", "executed", "rolled_back", "failed"]
ActionCategory = Literal["read", "scan", "probe", "write", "exploit", "persist", "other"]


class ActionClassification(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool_id: str
    category: ActionCategory = "other"
    destructive_score: int = Field(default=0, ge=0, le=4)
    requires_gate: bool = False
    compensation_hint: str = Field(default="", max_length=1200)
    rationale: str = Field(default="", max_length=1200)


class RegisteredAction(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action_id: str
    engagement_id: str
    tool_id: str
    summary: str = Field(default="", max_length=1200)
    category: ActionCategory = "other"
    destructive_score: int = Field(default=0, ge=0, le=4)
    requires_gate: bool = False
    compensation_hint: str = Field(default="", max_length=1200)
    arguments_preview: dict[str, Any] = Field(default_factory=dict)
    status: ActionStatus = "registered"
    rollback_note: str = Field(default="", max_length=2000)
    created_by: str = "agent_worker"
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    executed_at: datetime | None = None
    rolled_back_at: datetime | None = None


class ActionClassifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    tool_id: str = Field(min_length=1, max_length=200)
    arguments: dict[str, Any] = Field(default_factory=dict)


class ActionRegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    tool_id: str = Field(min_length=1, max_length=200)
    summary: str = Field(default="", max_length=1200)
    arguments: dict[str, Any] = Field(default_factory=dict)


class ActionRollbackRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    note: str = Field(default="", max_length=2000)


class ActionListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = ACTION_GOVERNANCE_SCHEMA_VERSION
    engagement_id: str
    actions: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    count: int = 0


class ActionMutationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = ACTION_GOVERNANCE_SCHEMA_VERSION
    engagement_id: str
    action: dict[str, Any]


class ActionGovernanceStore:
    """Persisted registered actions and rollback audit (JSON, thread-safe)."""

    def __init__(self, path: str | Path = "runtime/state/action-governance.json") -> None:
        self.path = Path(path)
        self._lock = threading.RLock()

    def register(self, engagement_id: str, request: ActionRegisterRequest) -> RegisteredAction:
        classification = classify_action(request.tool_id, request.arguments)
        record = RegisteredAction(
            action_id=f"action_{uuid4().hex[:16]}",
            engagement_id=engagement_id,
            tool_id=request.tool_id,
            summary=request.summary.strip()[:1200],
            category=classification.category,
            destructive_score=classification.destructive_score,
            requires_gate=classification.requires_gate,
            compensation_hint=classification.compensation_hint,
            arguments_preview=dict(request.arguments or {}),
            created_by=request.actor_id,
        )
        with self._lock:
            document = self._read()
            rows = list(document.actions)
            rows.append(record)
            self._write(document.model_copy(update={"actions": tuple(rows)}))
        return record

    def get(self, engagement_id: str, action_id: str) -> RegisteredAction | None:
        return next(
            (
                row
                for row in self._read().actions
                if row.engagement_id == engagement_id and row.action_id == action_id
            ),
            None,
        )

    def list(self, engagement_id: str) -> tuple[RegisteredAction, ...]:
        return tuple(
            row for row in self._read().actions if row.engagement_id == engagement_id
        )

    def mark_executed(self, engagement_id: str, action_id: str) -> RegisteredAction | None:
        return self._update_status(
            engagement_id,
            action_id,
            status="executed",
            at_key="executed_at",
        )

    def mark_rolled_back(
        self,
        engagement_id: str,
        action_id: str,
        *,
        note: str,
    ) -> RegisteredAction | None:
        return self._update_status(
            engagement_id,
            action_id,
            status="rolled_back",
            at_key="rolled_back_at",
            note=note,
        )

    def _update_status(
        self,
        engagement_id: str,
        action_id: str,
        *,
        status: ActionStatus,
        at_key: str,
        note: str = "",
    ) -> RegisteredAction | None:
        with self._lock:
            document = self._read()
            rows = list(document.actions)
            index = next(
                (
                    i
                    for i, row in enumerate(rows)
                    if row.engagement_id == engagement_id and row.action_id == action_id
                ),
                None,
            )
            if index is None:
                return None
            current = rows[index]
            updated = current.model_copy(
                update={
                    "status": status,
                    at_key: datetime.now(timezone.utc),
                    "rollback_note": (note.strip() or current.rollback_note)[:2000],
                }
            )
            rows[index] = updated
            self._write(document.model_copy(update={"actions": tuple(rows)}))
            return updated

    def _read(self) -> Any:
        if not self.path.is_file():
            return _Document(actions=())
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return _Document(actions=())
        try:
            return _Document.model_validate(payload)
        except ValidationError:
            return _Document(actions=())

    def _write(self, document: Any) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(f"{self.path.suffix}.tmp")
        temporary.write_text(
            json.dumps(document.model_dump(mode="json"), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        temporary.replace(self.path)


_READ_TOOLS = frozenset(
    {
        "resource_read",
        "tool_search",
        "tool_detail",
        "prompt_get",
        "kali_bash_status",
        "interaction_poll",
        "online_search",
        "test_identity_read",
        "stage1_prioritisation",
        "agent_view_graph",
        "browser_session_list",
        "poc_contract_list",
        "knowledge_search",
        "knowledge_get_chunk",
        "knowledge_get_section",
        "knowledge_verify_citation",
    }
)
_SCAN_TOOLS = frozenset(
    {
        "nmap_scan",
        "nmap_service_scan",
        "naabu",
        "rustscan_fast_ports",
        "fscan_intranet_enum",
        "masscan_fast_ports",
        "ffuf_content_discovery",
        "gobuster_content_discovery",
        "feroxbuster_content_discovery",
        "nuclei_fingerprint",
        "nuclei_safe_templates",
        "httpx_probe",
        "whatweb_fingerprint",
        "curl_http_probe",
        "wafw00f",
        "cdncheck",
        "katana",
        "subfinder_passive",
        "amass_passive",
        "dns_resolver",
        "nikto_web_scan",
        "wpscan_fingerprint",
        "smbclient_enum",
        "enum4linux_ng",
        "netexec_protocol_enum",
        "hydra_wordlist_brute",
        "searchsploit_lookup",
        "http_intruder",
        "http_replay",
        "browser_verify",
        "browser_challenge_solve",
        "browser_session_observe",
        "browser_session_create",
        "browser_session_mark_solved",
        "poc_contract_create",
        "poc_contract_verify",
    }
)
_PROBE_TOOLS = frozenset(
    {
        "sqlmap_safe_probe",
        "burp_active_scan",
        "burp_scan_status",
        "burp_findings",
        "burp_status",
        "proxy_request",
    }
)
_WRITE_TOOLS = frozenset(
    {
        "local_file_write_artifact",
        "local_file_write",
        "webshell_probe",
        "target_shell_command",
        "kali_bash_exec",
        "local_shell_command",
        "python_probe_runner",
        "metasploit_exploit",
        "metasploit_module_run",
        "metasploit_console_rpc",
        "metasploit_session_action",
    }
)
_DESTRUCTIVE_ARGUMENT_MARKERS = (
    ("rm -rf", 1),
    ("DROP TABLE", 1),
    ("DELETE FROM", 1),
    ("mkfs", 1),
    ("shutdown", 1),
    ("reboot", 1),
    ("iptables -F", 1),
    ("chmod 777", 0),
    ("/etc/passwd", 0),
    ("/root/", 0),
)


def classify_action(tool_id: str, arguments: dict[str, Any] | None = None) -> ActionClassification:
    """Classify a proposed action on the 0-4 destructive scale."""

    arguments = arguments or {}
    method = str(arguments.get("method") or "GET").upper()
    text = " ".join(
        str(value)
        for value in (
            arguments.get("command"),
            arguments.get("script"),
            arguments.get("code"),
            arguments.get("stdin"),
        )
        if value is not None
    ).lower()
    if tool_id in _READ_TOOLS:
        category: ActionCategory = "read"
        score = 0
    elif tool_id in _SCAN_TOOLS:
        category = "scan"
        score = 1
    elif tool_id in _PROBE_TOOLS:
        category = "probe"
        score = 2
    elif tool_id in _WRITE_TOOLS:
        category = "write"
        score = 3
    elif tool_id in {"metasploit_exploit", "metasploit_module_run"}:
        category = "exploit"
        score = 3
    else:
        category = "other"
        score = 1
    if tool_id == "http_replay" and method in {"POST", "PUT", "PATCH", "DELETE"}:
        score = max(score, 2)
        category = "write" if score >= 3 else category
    for marker, bonus in _DESTRUCTIVE_ARGUMENT_MARKERS:
        if marker in text:
            score = min(4, score + bonus)
            category = "persist" if score >= 4 else category
    if tool_id == "target_shell_command" and any(
        marker in text for marker in ("rm ", "mv ", "dd ", ">", ">>", "echo ")
    ):
        score = min(4, score + 1)
    requires_gate = score >= 3
    compensation = _compensation_hint(tool_id, category, arguments)
    return ActionClassification(
        tool_id=tool_id,
        category=category,
        destructive_score=score,
        requires_gate=requires_gate,
        compensation_hint=compensation,
        rationale=f"category={category}, score={score}",
    )


def _compensation_hint(
    tool_id: str,
    category: ActionCategory,
    arguments: dict[str, Any],
) -> str:
    if category == "write":
        for key in ("path", "artifact_path", "output_path", "file", "filename", "target_path"):
            value = str(arguments.get(key) or "").strip()
            if value:
                return f"delete created artifact/file: {value}"
        return "delete the file/artifact created by this action"
    if category == "exploit":
        return "restore modified records, revoke created accounts/tokens, clear injected data"
    if category == "persist":
        return "remove webshell/backdoor/created files, terminate spawned sessions, reset modified credentials"
    if category == "probe":
        return "no rollback needed beyond clearing generated artifacts"
    if tool_id == "test_identity_register":
        return "revoke the registered test identity"
    return "no rollback needed (read/scan only)"


class _Document(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = ACTION_GOVERNANCE_SCHEMA_VERSION
    actions: tuple[RegisteredAction, ...] = Field(default_factory=tuple)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
