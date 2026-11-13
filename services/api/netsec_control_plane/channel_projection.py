"""Canonical channel read model shared by every console surface."""

from __future__ import annotations

from collections import OrderedDict
import threading
from typing import Any
from weakref import WeakKeyDictionary

from .channel_journal import (
    ChannelEntry,
    merge_channel_entries,
    obligation_channel_entries,
)
from .host_target_projection import host_target_channel_entries_for_engagement
from .obligation_runtime import events_of_mission, obligation_ledger_from_events


_CACHE_LOCK = threading.RLock()
_ENTRY_CACHE: WeakKeyDictionary[Any, OrderedDict[Any, tuple[tuple[ChannelEntry, ...], str]]] = (
    WeakKeyDictionary()
)
_MAX_CACHE_ENTRIES = 64


def _event_signature(store: Any, engagement_id: str) -> tuple[int, str]:
    signature_reader = getattr(store, "event_ledger_signature", None)
    if callable(signature_reader):
        count, latest_sequence = signature_reader(engagement_id)
        return int(count), str(latest_sequence)
    count_reader = getattr(store, "count_events", None)
    count = int(count_reader(engagement_id)) if callable(count_reader) else -1
    recent = tuple(store.list_recent_events(engagement_id, limit=1))
    latest = str(getattr(recent[-1], "event_id", "") or "") if recent else ""
    return count, latest


def _journal_generation(entries: tuple[ChannelEntry, ...]) -> tuple[int, str]:
    return (
        len(entries),
        max((entry.updated_at.isoformat() for entry in entries), default=""),
    )


def _cache_lookup(key: tuple[Any, ...]) -> tuple[tuple[ChannelEntry, ...], str] | None:
    store = key[0]
    try:
        with _CACHE_LOCK:
            cache = _ENTRY_CACHE.get(store)
            if cache is None:
                return None
            value = cache.get(key)
            if value is not None:
                cache.move_to_end(key)
            return value
    except TypeError:
        return None


def _cache_store(
    key: tuple[Any, ...],
    value: tuple[tuple[ChannelEntry, ...], str],
) -> None:
    store = key[0]
    try:
        with _CACHE_LOCK:
            cache = _ENTRY_CACHE.setdefault(store, OrderedDict())
            cache[key] = value
            cache.move_to_end(key)
            while len(cache) > _MAX_CACHE_ENTRIES:
                cache.popitem(last=False)
    except TypeError:
        return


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
    cache_key = (
        store,
        engagement_id,
        mission_id,
        id(journal_store),
        _event_signature(store, engagement_id),
        _journal_generation(persisted),
    )
    cached = _cache_lookup(cache_key)
    if cached is not None:
        return cached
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
        result = (merge_channel_entries(host_entries), "obligation_ledger")
        _cache_store(cache_key, result)
        return result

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
        result = (
            merge_channel_entries(merged, explicit_work_orders),
            "obligation_ledger",
        )
        _cache_store(cache_key, result)
        return result

    if mission_id:
        host_ids = {entry.channel_id for entry in host_entries}
        persisted = tuple(
            entry for entry in persisted if entry.channel_id in host_ids
        )
    result = (merge_channel_entries(persisted), "legacy_attempt_history")
    _cache_store(cache_key, result)
    return result


__all__ = ["canonical_channel_entries"]
