"""First-run readiness projection and durable operator dismissal marker."""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


ONBOARDING_SCHEMA_VERSION = "netsec.runtime_v3_onboarding/1"
MARKER_SCHEMA_VERSION = "netsec.runtime_v3_onboarding_marker/1"


class OnboardingStore:
    """Persist only onboarding completion metadata, never settings or secrets."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def read(self) -> tuple[dict[str, Any], bool]:
        if not self.path.exists():
            return {}, True
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}, False
        if not isinstance(raw, dict):
            return {}, False
        if str(raw.get("schema_version") or "") != MARKER_SCHEMA_VERSION:
            return {}, False
        return raw, True

    def mark(
        self,
        *,
        skipped: bool,
        actor_id: str,
    ) -> dict[str, Any]:
        now = datetime.now(timezone.utc)
        payload = {
            "schema_version": MARKER_SCHEMA_VERSION,
            "completed": True,
            "skipped": bool(skipped),
            "completed_at": now.isoformat(),
            "actor_id": str(actor_id or "admin").strip() or "admin",
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(
            prefix=f".{self.path.name}.",
            dir=self.path.parent,
        )
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                json.dump(payload, stream, ensure_ascii=False, sort_keys=True, indent=2)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
        return payload


class OnboardingView(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = ONBOARDING_SCHEMA_VERSION
    required: bool
    completed: bool
    skipped: bool = False
    completed_at: datetime | None = None
    marker_valid: bool = True
    auth_enabled: bool
    model_configured: bool
    model_provider: str = ""
    model: str = ""
    environment_profile_count: int = Field(default=0, ge=0)
    recommended_environment_profile: str = ""
    environment_error: str = ""
    project_count: int = Field(default=0, ge=0)


class OnboardingCompleteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    skipped: bool = False
    actor_id: str = Field(default="admin", min_length=1, max_length=120)


def _parse_datetime(value: Any) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def build_onboarding_view(
    *,
    marker: dict[str, Any],
    marker_valid: bool,
    auth_enabled: bool,
    model_config_store: Any,
    environment_profile_store: Any,
    product_store: Any,
) -> OnboardingView:
    try:
        model_status = model_config_store.get_status()
        model_configured = bool(getattr(model_status, "configured", False))
        model_provider = str(getattr(model_status, "provider", "") or "")
        model = str(getattr(model_status, "model", "") or "")
    except Exception:  # noqa: BLE001 - onboarding remains diagnosable
        model_configured = False
        model_provider = ""
        model = ""
    environment_ids: tuple[str, ...] = ()
    environment_error = ""
    try:
        profiles = environment_profile_store.response().profiles
        environment_ids = tuple(
            str(item.profile_id) for item in profiles if str(item.profile_id)
        )
    except Exception as exc:  # noqa: BLE001
        environment_error = f"{type(exc).__name__}: {exc}"[:240]
    try:
        project_count = len(tuple(product_store.list_projects()))
    except Exception:  # noqa: BLE001
        project_count = 0
    recommended = (
        "kali-full"
        if "kali-full" in environment_ids
        else (environment_ids[0] if environment_ids else "")
    )
    completed = bool(marker.get("completed")) if marker_valid else False
    skipped = bool(marker.get("skipped")) if completed else False
    required = bool(
        not completed
        and project_count == 0
        and not model_configured
    )
    return OnboardingView(
        required=required,
        completed=completed,
        skipped=skipped,
        completed_at=_parse_datetime(marker.get("completed_at")),
        marker_valid=marker_valid,
        auth_enabled=bool(auth_enabled),
        model_configured=model_configured,
        model_provider=model_provider,
        model=model,
        environment_profile_count=len(environment_ids),
        recommended_environment_profile=recommended,
        environment_error=environment_error,
        project_count=project_count,
    )


__all__ = [
    "OnboardingCompleteRequest",
    "OnboardingStore",
    "OnboardingView",
    "build_onboarding_view",
]
