from __future__ import annotations

import threading
from typing import Any

from fastapi import Query

from netsec_v2_contracts import (
    ContractViolation,
)

from .channel_journal import (
    ChannelAttempt,
    ChannelJournalEntryResponse,
    ChannelJournalListResponse,
    ChannelJournalRecordRequest,
    ChannelJournalRecordResponse,
    journal_summary_payload,
)
from .channel_projection import canonical_channel_entries
from .event_emitter import emit_control_plane_event
from .learning_loop import (
    DEFAULT_SKILL_CATALOG,
)



def register_engagement_channel_journal_routes(
    app: Any,
    *,
    _regenerate_learning_recommendations: Any,
    active_channel_journal_store: Any,
    active_store: Any,
) -> None:
    @app.get(
        "/engagements/{engagement_id}/channel-journal",
        response_model=ChannelJournalListResponse,
    )
    def list_channel_journal(
        engagement_id: str,
        kind: str | None = Query(default=None, pattern="^(web|host)$"),
        status: str | None = Query(default=None, pattern="^(open|in_progress|validated|rejected|deferred|done)$"),
        mission_id: str = Query(default=""),
    ) -> ChannelJournalListResponse:
        active_store.get_engagement(engagement_id)
        merged, authority = canonical_channel_entries(
            active_store,
            engagement_id,
            journal_store=active_channel_journal_store,
            mission_id=mission_id,
        )
        entries = tuple(
            entry
            for entry in merged
            if (kind is None or entry.kind == kind)
            and (status is None or entry.status == status)
        )
        summary = journal_summary_payload(
            entries,
            skill_catalog=DEFAULT_SKILL_CATALOG,
        )
        summary["authority"] = authority
        return ChannelJournalListResponse(
            engagement_id=engagement_id,
            entries=tuple(entry.model_dump(mode="json") for entry in entries),
            count=len(entries),
            summary=summary,
        )
    @app.get(
        "/engagements/{engagement_id}/channel-journal/{channel_id}",
        response_model=ChannelJournalEntryResponse,
    )
    def get_channel_journal_entry(engagement_id: str, channel_id: str) -> ChannelJournalEntryResponse:
        active_store.get_engagement(engagement_id)
        entries, _authority = canonical_channel_entries(
            active_store,
            engagement_id,
            journal_store=active_channel_journal_store,
        )
        entry = next(
            (item for item in entries if item.channel_id == channel_id),
            None,
        )
        if entry is None:
            entry = active_channel_journal_store.get(engagement_id, channel_id)
        if entry is None:
            raise ContractViolation("channel journal entry not found")
        return ChannelJournalEntryResponse(
            engagement_id=engagement_id,
            entry=entry.model_dump(mode="json"),
        )
    @app.post(
        "/engagements/{engagement_id}/channel-journal:record",
        response_model=ChannelJournalRecordResponse,
    )
    def record_channel_journal_entry(
        engagement_id: str,
        request: ChannelJournalRecordRequest,
    ) -> ChannelJournalRecordResponse:
        active_store.get_engagement(engagement_id)
        if request.verdict != "unresolved":
            raise ContractViolation(
                "Channel journal cannot record a security verdict; submit evidence "
                "through the canonical obligation and Evidence Judge path"
            )
        entry = active_channel_journal_store.ensure(
            engagement_id,
            channel_id=request.channel_id,
            kind=request.kind,
            label=request.label,
            target=request.target,
            finding_id=request.finding_id,
            priority=request.priority,
        )
        attempt = ChannelAttempt(
            attempt_id=f"operator_steering:{entry.channel_id}:{request.summary}:{request.next_action}",
            tool_id="operator_steering",
            status="completed",
            summary=(request.summary or request.next_action or "operator steering")[:2000],
        )
        active_channel_journal_store.append_attempt(
            engagement_id,
            entry.channel_id,
            attempt,
        )
        updated = active_channel_journal_store.set_next_action(
            engagement_id,
            entry.channel_id,
            request.next_action,
        )
        final = updated or entry
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="channel_journal.recorded",
            actor=request.actor_id,
            payload={
                "schema_version": "netsec.channel_journal_event/1",
                "channel_id": final.channel_id,
                "kind": final.kind,
                "target": final.target,
                "finding_id": final.finding_id,
                "authority": "attempt_history_only",
                "attempt_count": len(final.attempts),
                "next_action": final.next_action,
            },
        )
        threading.Thread(
            target=_regenerate_learning_recommendations,
            args=(engagement_id, "channel_journal_auto"),
            name=f"learning-refresh-{str(engagement_id)[-10:]}",
            daemon=True,
        ).start()
        return ChannelJournalRecordResponse(
            engagement_id=engagement_id,
            channel_id=final.channel_id,
            entry=final.model_dump(mode="json"),
        )
