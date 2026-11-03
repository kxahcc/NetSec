from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

import threading
from fastapi import Query
from netsec_v2_contracts import (
    ContractViolation,
)
from .channel_journal import (
    ChannelJournalEntryResponse,
    ChannelJournalListResponse,
    ChannelJournalRecordRequest,
    ChannelJournalRecordResponse,
    journal_summary_payload,
    merge_channel_entries,
)
from .host_target_projection import host_target_channel_entries_for_engagement
from .learning_loop import (
    DEFAULT_SKILL_CATALOG,
)

from typing import Any
# NOTE: no names from the wildcard imports are used by this module.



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
        host_entries = host_target_channel_entries_for_engagement(
            active_store,
            engagement_id,
            mission_id=mission_id,
        )
        persisted_entries = active_channel_journal_store.list(engagement_id)
        if mission_id:
            host_channel_ids = {entry.channel_id for entry in host_entries}
            persisted_entries = tuple(
                entry
                for entry in persisted_entries
                if entry.channel_id in host_channel_ids
            )
        merged = merge_channel_entries(
            persisted_entries,
            host_entries,
        )
        entries = tuple(
            entry
            for entry in merged
            if (kind is None or entry.kind == kind)
            and (status is None or entry.status == status)
        )
        return ChannelJournalListResponse(
            engagement_id=engagement_id,
            entries=tuple(entry.model_dump(mode="json") for entry in entries),
            count=len(entries),
            summary=journal_summary_payload(
                entries,
                skill_catalog=DEFAULT_SKILL_CATALOG,
            ),
        )
    @app.get(
        "/engagements/{engagement_id}/channel-journal/{channel_id}",
        response_model=ChannelJournalEntryResponse,
    )
    def get_channel_journal_entry(engagement_id: str, channel_id: str) -> ChannelJournalEntryResponse:
        active_store.get_engagement(engagement_id)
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
        entry = active_channel_journal_store.ensure(
            engagement_id,
            channel_id=request.channel_id,
            kind=request.kind,
            label=request.label,
            target=request.target,
            finding_id=request.finding_id,
            priority=request.priority,
        )
        updated = active_channel_journal_store.set_verdict(
            engagement_id,
            entry.channel_id,
            verdict=request.verdict,
            summary=request.summary,
            evidence_ref_ids=request.evidence_ref_ids,
            next_action=request.next_action,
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
                "verdict": final.verdict,
                "status": final.status,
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
