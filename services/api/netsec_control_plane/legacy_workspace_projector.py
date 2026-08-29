"""Project the current (legacy) projections into the new WorkspaceState.

C-2a equivalent-projection step.  The live event stream does not yet emit the
V2 workspace contract (``channel.update`` / ``finding.promoted``); those are
the future C-2b contract.  Until then the authoritative old projections are:

* ``ChannelJournalStore`` for channel verdicts / evidence refs / attempts
* report ``vulnerability_findings`` section for confirmed findings

This module only *reads* those projections and builds the same factual state
the new engine will consume, so we can validate the state schema before any
old graph behaviour changes.  It does not write events or findings.
"""

from __future__ import annotations

from typing import Any, Mapping, Sequence

from .workspace_state import (
    CANDIDATE,
    CONFIRMED,
    DEGRADED,
    REFUTED,
    Channel,
    WorkspaceState,
)


def _as_str(value: Any, default: str = "") -> str:
    if value is None:
        return default
    if isinstance(value, str):
        return value.strip()
    return str(value).strip()


def _clean_refs(values: Any) -> list[str]:
    """Drop empty and literal ``None`` evidence refs from legacy report rows."""
    out: list[str] = []
    for raw in values or ():
        ref = _as_str(raw)
        if ref and ref.lower() != "none" and ref not in out:
            out.append(ref)
    return out


def channel_status_from_verdict(verdict: str | None) -> str:
    """Map the legacy ChannelJournal verdict to the workspace status vocabulary.

    ``deferred`` is the only non-terminal legacy verdict that has no exact
    workspace equivalent; it is represented as ``degraded`` with an explicit
    reason, preserving the fact that the channel was not confirmed.
    """
    normalized = _as_str(verdict).lower()
    if normalized == "confirmed":
        return CONFIRMED
    if normalized == "refuted":
        return REFUTED
    if normalized == "deferred":
        return DEGRADED
    return CANDIDATE


def map_channel_entry(entry: Any) -> Channel:
    """Convert a legacy ``ChannelEntry`` (or its dict) into ``Channel``."""
    if isinstance(entry, Mapping):
        get = lambda key, default=None: entry.get(key, default)  # noqa: E731
    else:
        get = lambda key, default=None: getattr(entry, key, default)  # noqa: E731

    verdict = _as_str(get("verdict"))
    status = channel_status_from_verdict(verdict)
    evidence_refs = _clean_refs(get("evidence_ref_ids"))
    return Channel(
        channel_id=_as_str(get("channel_id")),
        category=_as_str(get("finding_id")),
        target=_as_str(get("target")),
        status=status,
        evidence_refs=evidence_refs,
        degraded_reason="deferred" if status == DEGRADED else "",
    )


def project_channels(entries: Sequence[Any]) -> dict[str, Channel]:
    """Project the legacy ChannelJournal entries (attempt-level) into channels.

    This is the old *attempt* journal, not the vulnerability-channel view the
    new state machine uses.  It is kept for completeness; the equivalence
    validator prefers report-based vulnerability channels when available.
    """
    channels: dict[str, Channel] = {}
    for entry in entries:
        channel = map_channel_entry(entry)
        if channel.channel_id:
            channels[channel.channel_id] = channel
    return channels


def map_report_finding_to_channel(item: Any) -> Channel | None:
    """Convert a report finding item into a vulnerability channel."""
    if isinstance(item, Mapping):
        get = lambda key, default=None: item.get(key, default)  # noqa: E731
    else:
        get = lambda key, default=None: getattr(item, key, default)  # noqa: E731

    finding_id = _as_str(get("finding_id"))
    if not finding_id:
        return None
    verified = bool(get("verified")) is True
    return Channel(
        channel_id=finding_id,
        category=_as_str(get("category")),
        target=_as_str(get("target")),
        status=CONFIRMED if verified else CANDIDATE,
        evidence_refs=_clean_refs(get("evidence_ids")),
        degraded_reason="",
    )


def project_channels_from_report(sections: Sequence[Any]) -> dict[str, Channel]:
    channels: dict[str, Channel] = {}
    for section in sections:
        if isinstance(section, Mapping):
            get_section = lambda key, default=None: section.get(key, default)  # noqa: E731
        else:
            get_section = lambda key, default=None: getattr(section, key, default)  # noqa: E731
        if _as_str(get_section("section_id")) != "vulnerability_findings":
            continue
        for item in get_section("items") or ():
            channel = map_report_finding_to_channel(item)
            if channel is not None:
                channels[channel.channel_id] = channel
    return channels


def map_finding_item(item: Any) -> tuple[str, dict[str, Any]] | None:
    """Convert a report finding item to ``(finding_id, workspace finding)``.

    Only verified findings become ``confirmed``; candidate/refuted items are
    intentionally skipped because the workspace finding map is the promoted
    finding view.
    """
    if isinstance(item, Mapping):
        get = lambda key, default=None: item.get(key, default)  # noqa: E731
    else:
        get = lambda key, default=None: getattr(item, key, default)  # noqa: E731

    finding_id = _as_str(get("finding_id"))
    if not finding_id:
        return None
    if bool(get("verified")) is not True:
        return None
    evidence_refs = _clean_refs(get("evidence_ids"))
    return finding_id, {
        "status": CONFIRMED,
        "evidence_refs": evidence_refs,
    }


def project_findings(sections: Sequence[Any]) -> dict[str, dict[str, Any]]:
    findings: dict[str, dict[str, Any]] = {}
    for section in sections:
        if isinstance(section, Mapping):
            get_section = lambda key, default=None: section.get(key, default)  # noqa: E731
        else:
            get_section = lambda key, default=None: getattr(section, key, default)  # noqa: E731
        if _as_str(get_section("section_id")) != "vulnerability_findings":
            continue
        for item in get_section("items") or ():
            mapped = map_finding_item(item)
            if mapped is not None:
                findings[mapped[0]] = mapped[1]
    return findings


def build_workspace_state(
    engagement_id: str,
    *,
    channel_entries: Sequence[Any] | None = None,
    report_sections: Sequence[Any],
) -> WorkspaceState:
    """Build the projected workspace state from the current old projections.

    ``report_sections`` is the authoritative vulnerability-channel/finding
    view (report findings map directly to confirmed/candidate channels).
    ``channel_entries``, when supplied, is the legacy ChannelJournal attempt
    journal and is used only for contexts where that view is requested.
    """
    if channel_entries:
        channels = project_channels(channel_entries)
    else:
        channels = project_channels_from_report(report_sections)
    return WorkspaceState(
        engagement_id=engagement_id,
        channels=channels,
        findings=project_findings(report_sections),
        hypotheses={},
        journal=[],
    )
