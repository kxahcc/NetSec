"""Redaction for model actions and runtime records before durable persistence."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

from netsec_runtime_v3_contracts import (
    AgentAction,
    ArtifactRef,
    EvidenceRef,
    Observation,
    RunCheckpoint,
    RunEventType,
)

from agent.verification.evidence_redaction import redact_evidence_text


_SECRET_KEYS = frozenset(
    {
        "access_key",
        "apikey",
        "api_key",
        "authorization",
        "cookie",
        "cookies",
        "credential",
        "credentials",
        "passwd",
        "password",
        "private_key",
        "secret",
        "secret_key",
        "set_cookie",
        "token",
    }
)
_SECRET_KEY_SUFFIXES = (
    "_access_key",
    "_api_key",
    "_auth",
    "_cookie",
    "_credential",
    "_credentials",
    "_passwd",
    "_password",
    "_private_key",
    "_secret",
    "_secret_key",
    "_token",
)
# Lease fencing values are monotonic concurrency markers, not credentials.
_NON_SECRET_KEYS = frozenset({"fencing_token"})
_SUBMISSION_KEYS = frozenset(
    {
        "answer",
        "flag",
        "raw_body",
        "raw_body_base64",
        "raw_solution",
        "raw_submission",
        "solution",
        "submission",
        "submission_body",
    }
)
_SECRET_VALUE_PATTERNS = (
    re.compile(r"(?<![A-Za-z0-9])(?:sk|pk|rk)-[A-Za-z0-9_-]{8,}"),
    re.compile(r"(?<![A-Za-z0-9])(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{12,}"),
    re.compile(r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}"),
    re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?"
        r"-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
        re.DOTALL,
    ),
    re.compile(r"(?i)\b(?:flag|ctf|picoctf|htb)\{[^}\r\n]{1,256}\}"),
    re.compile(r"(?i)\b(?:flag|solution|answer)\s*[:=]\s*[^\s,;]{4,}"),
)


def _sensitive_key(key: str) -> bool:
    normalized = re.sub(r"[^a-z0-9]+", "_", str(key).casefold()).strip("_")
    if normalized in _NON_SECRET_KEYS:
        return False
    return (
        normalized in _SECRET_KEYS
        or normalized in _SUBMISSION_KEYS
        or normalized.endswith(_SECRET_KEY_SUFFIXES)
    )


def _redact_text(value: str) -> str:
    if not value or not value.strip():
        return value
    lead_length = len(value) - len(value.lstrip())
    trail_length = len(value) - len(value.rstrip())
    leading = value[:lead_length]
    trailing = value[len(value) - trail_length :] if trail_length else ""
    core = value.strip()
    if core.startswith(("{", "[")):
        try:
            parsed = json.loads(core)
        except (TypeError, ValueError):
            pass
        else:
            rendered = json.dumps(
                redact_persisted_value(parsed),
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            return leading + rendered + trailing
    redacted = redact_evidence_text(core, max(4096, len(core) * 2))
    for pattern in _SECRET_VALUE_PATTERNS:
        redacted = pattern.sub("[REDACTED]", redacted)
    return leading + redacted + trailing


def redact_persisted_value(value: Any, *, key: str = "") -> Any:
    """Return a persistence-safe copy without mutating execution state."""

    if key and _sensitive_key(key):
        return "[REDACTED]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return _redact_text(value)
    if isinstance(value, (bytes, bytearray)):
        return f"[BINARY:{len(value)}]"
    if isinstance(value, Mapping):
        return {
            str(item_key): redact_persisted_value(item_value, key=str(item_key))
            for item_key, item_value in value.items()
        }
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return [redact_persisted_value(item) for item in value]
    return _redact_text(str(value))


def redact_action_for_persistence(action: AgentAction) -> dict[str, Any]:
    return dict(redact_persisted_value(action.model_dump(mode="json")))


def redact_observation_for_persistence(observation: Observation) -> dict[str, Any]:
    return dict(redact_persisted_value(observation.model_dump(mode="json")))


def redact_evidence_for_persistence(evidence: EvidenceRef) -> dict[str, Any]:
    return dict(redact_persisted_value(evidence.model_dump(mode="json")))


def redact_artifact_for_persistence(artifact: ArtifactRef) -> dict[str, Any]:
    return dict(redact_persisted_value(artifact.model_dump(mode="json")))


def redact_checkpoint_for_persistence(
    checkpoint: RunCheckpoint | None,
) -> RunCheckpoint | None:
    if checkpoint is None:
        return None
    updates: dict[str, Any] = {}
    if checkpoint.pending_action:
        updates["pending_action"] = dict(
            redact_persisted_value(checkpoint.pending_action)
        )
    if checkpoint.state:
        updates["state"] = dict(redact_persisted_value(checkpoint.state))
    if checkpoint.mutation_state:
        updates["mutation_state"] = dict(
            redact_persisted_value(checkpoint.mutation_state)
        )
    feedback = checkpoint.latest_evaluator_feedback
    if feedback is not None:
        updates["latest_evaluator_feedback"] = feedback.model_copy(
            update={"message": _redact_text(feedback.message)}
        )
    return checkpoint.model_copy(update=updates) if updates else checkpoint


def redact_event_for_persistence(
    event_type: RunEventType,
    payload: Mapping[str, Any],
    checkpoint: RunCheckpoint | None,
) -> tuple[dict[str, Any], RunCheckpoint | None]:
    """Redact one event payload/checkpoint without changing report hash inputs."""

    value = getattr(event_type, "value", str(event_type))
    if value in {
        RunEventType.REPORT_STARTED.value,
        RunEventType.REPORT_COMPLETED.value,
    }:
        redacted: dict[str, Any] = dict(payload)
    else:
        redacted = dict(redact_persisted_value(payload))
        if value == RunEventType.RUN_FINISHED.value and (
            str(payload.get("status") or "") == "succeeded"
            and str(payload.get("reason") or "") == "evaluator_accepted"
        ):
            redacted["answer"] = str(payload.get("answer") or "")
        if value == RunEventType.EVALUATOR_FEEDBACK.value:
            original_feedback = payload.get("feedback")
            redacted_feedback = redacted.get("feedback")
            if isinstance(original_feedback, Mapping) and isinstance(
                redacted_feedback, dict
            ):
                original_receipt = original_feedback.get("receipt")
                redacted_receipt = redacted_feedback.get("receipt")
                if isinstance(original_receipt, Mapping) and isinstance(
                    redacted_receipt, dict
                ):
                    disposition = str(
                        original_receipt.get("disposition") or ""
                    )
                    if (
                        str(original_feedback.get("status") or "") == "accepted"
                        and disposition in {"accepted", "duplicate"}
                    ):
                        accepted_answer = str(
                            original_receipt.get("accepted_answer") or ""
                        )[:16000]
                        if accepted_answer:
                            redacted_receipt["accepted_answer"] = accepted_answer
        if value == RunEventType.OFFICIAL_RESULT_RECORDED.value:
            original_finding = payload.get("finding")
            redacted_finding = redacted.get("finding")
            if isinstance(original_finding, Mapping) and isinstance(
                redacted_finding, dict
            ):
                verified_result = str(
                    original_finding.get("verified_result") or ""
                )[:16000]
                if verified_result:
                    redacted_finding["verified_result"] = verified_result
    return redacted, redact_checkpoint_for_persistence(checkpoint)


__all__ = [
    "redact_action_for_persistence",
    "redact_artifact_for_persistence",
    "redact_checkpoint_for_persistence",
    "redact_event_for_persistence",
    "redact_evidence_for_persistence",
    "redact_observation_for_persistence",
    "redact_persisted_value",
]

