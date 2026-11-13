"""Canonical channel read model shared by every console surface."""

from __future__ import annotations

from typing import Any

from .channel_journal import (
    ChannelEntry,
    merge_channel_entries,
    obligation_channel_entries,
)
from .host_target_projection import host_target_channel_entries_for_engagement
from .obligation_runtime import events_of_mission, obligation_ledger_from_events


def canonical_channel_entries(
    store: Any,
    engagement_id: str,
    *,
    journal_store: Any,
    mission_id: str = "",
) -> tuple[tuple[ChannelEntry, ...], str]:
    """Return the authoritative channel rows and their source kind.

    Current runs read the obligation ledger (Stage 1) and persistent Host state
    (Stage 2). The append-only attempt journal can contribute attempts only when
    its channel id matches the canonical obligation id. Historical runs that
    predate either ledger are exposed as explicitly labelled attempt history.
    """

    persisted: tuple[ChannelEntry, ...] = tuple(journal_store.list(engagement_id))
    all_events = tuple(store.list_events(engagement_id))
    mission_events = (
        tuple(events_of_mission(all_events, mission_id))
        if mission_id
        else all_events
    )
    host_entries = tuple(
        host_target_channel_entries_for_engagement(
            store,
            engagement_id,
            mission_id=mission_id,
        )
    )
    if mission_id and host_entries:
        # A Host mission owns its own channel set. Do not mix Stage-1 facts from
        # other missions into the Host graph.
        return merge_channel_entries(host_entries), "obligation_ledger"

    obligations = obligation_channel_entries(
        obligation_ledger_from_events(mission_events),
        engagement_id=engagement_id,
        attempt_history=persisted,
    )
    merged = merge_channel_entries(obligations, host_entries)
    if merged:
        canonical_ids = {entry.channel_id for entry in merged}
        # API-contract planning is an explicit operator/agent work order, not
        # historical attempt noise. Keep those finding-backed journal rows when
        # the obligation/Host ledger is non-empty; otherwise planning appears
        # to succeed but the planned channels are immediately hidden.
        explicit_work_orders = tuple(
            entry
            for entry in persisted
            if entry.finding_id and entry.channel_id not in canonical_ids
        )
        return merge_channel_entries(merged, explicit_work_orders), "obligation_ledger"

    if mission_id:
        host_ids = {entry.channel_id for entry in host_entries}
        persisted = tuple(
            entry for entry in persisted if entry.channel_id in host_ids
        )
    return merge_channel_entries(persisted), "legacy_attempt_history"


__all__ = ["canonical_channel_entries"]
