"""The mapping layer's deliverable, and where its ratings come from (C41).

The design says the mapping layer is an independent deliverable: an asset inventory, a
profile, a **risk grading** and a **ranked target set** the selection layer consumes.  The
pieces existed -- five readings, a ranked ``target_set``, ``risk_rated_rate`` -- but nothing
produced the ratings, so the rate was always zero and the target set always empty: the
mapping ran and handed the selector nothing.

The rating is the **model's** call (I6.1): it already names units and leads through the
hypothesis channel, and each lead carries a risk level and a why.  This module reads those
recorded ratings -- one source, the same events -- and hands them to the ledger and to the
deliverable.  A unit nobody rated stays unrated and is counted, never filled in from a
class table.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from .recon_obligations import _canonical_unit, RISK_RANK

_RISK_LEVELS = frozenset(RISK_RANK)


def _event_type(event: Any) -> str:
    if isinstance(event, Mapping):
        return str(event.get("event_type") or "")
    return str(getattr(event, "event_type", "") or "")


def _payload(event: Any) -> Mapping[str, Any]:
    payload = event.get("payload") if isinstance(event, Mapping) else getattr(event, "payload", None)
    if isinstance(payload, Mapping) and isinstance(payload.get("payload"), Mapping):
        return payload["payload"]
    return payload if isinstance(payload, Mapping) else {}


def _rows_of(body: Mapping[str, Any]) -> tuple[Mapping[str, Any], ...]:
    for key in ("agent_hypotheses", "hypotheses"):
        rows = body.get(key)
        if isinstance(rows, (list, tuple)):
            return tuple(row for row in rows if isinstance(row, Mapping))
    return ()


def unit_ratings_from_events(events: Iterable[Any]) -> dict[str, str]:
    """``{unit: level}`` from the ratings the model recorded, last one wins."""

    ratings: dict[str, str] = {}
    for event in events or ():
        body = _payload(event)
        for container in (body, body.get("metadata") if isinstance(body.get("metadata"), Mapping) else {}):
            for row in _rows_of(container):
                unit = _canonical_unit(row.get("target") or row.get("url") or row.get("endpoint"))
                level = str(row.get("risk") or row.get("risk_level") or "").strip().lower()
                if unit and level in _RISK_LEVELS:
                    ratings[unit] = level
    return ratings


def minimal_profile_from_assessment(assessment: Any) -> dict[str, Any]:
    """The minimal profile a named unit owes, read from what the run actually observed.

    The route used to call ``summarize_recon_deliverable`` without a profile at all, so
    ``minimal_profile_gaps(None)`` reported all four facts as missing on every single-input
    engagement no matter what the run had collected -- and that reading is what blocks disposal
    ("补齐前不允许进入处置"), so the entry that straight-to-disposal exists for could never
    enter it.  These are the run's own observations, not a second source.
    """

    surface = getattr(assessment, "web_surface", None) if assessment is not None else None
    if surface is None:
        return {}
    observations = tuple(getattr(surface, "service_observations", ()) or ())
    technologies: list[str] = []
    for observation in observations:
        technologies.extend(str(item) for item in (getattr(observation, "technologies", ()) or ()) if str(item).strip())
    technologies.extend(str(item) for item in (getattr(surface, "technologies", ()) or ()) if str(item).strip())
    login_interfaces = [str(item) for item in (getattr(surface, "login_interfaces", ()) or ()) if str(item).strip()]
    for observation in observations:
        url = str(getattr(observation, "url", "") or "").lower()
        if any(token in url for token in ("login", "signin", "sso", "auth")):
            login_interfaces.append(str(getattr(observation, "url", "")))
    open_ports: list[str] = []
    for observation in observations:
        host = str(getattr(observation, "host", "") or "").strip()
        port = getattr(observation, "port", None)
        if host and port:
            open_ports.append(f"{host}:{port}")
    for service in (getattr(surface, "services", ()) or ()):
        if str(service).strip():
            open_ports.append(str(service))
    return {
        "fingerprint": sorted(set(technologies)),
        "technology": sorted(set(technologies)),
        "auth_wall": sorted(set(login_interfaces)),
        "open_ports": sorted(set(open_ports)),
    }


def summarize_recon_deliverable(
    events: Iterable[Any],
    *,
    ledger: Any = None,
    entry_roots: Iterable[Any] = (),
    profile: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """The mapping deliverable: five readings, the risk grading and the ranked target set."""

    from .obligation_runtime import obligation_ledger_from_events
    from .recon_obligations import recon_summary

    recorded = tuple(events)
    active_ledger = ledger if ledger is not None else obligation_ledger_from_events(recorded)
    summary = recon_summary(active_ledger, risk_by_unit=unit_ratings_from_events(recorded))
    # C44: how the run was started decides how much mapping it owes, and a named unit still
    # owes its minimal profile before disposal.
    from .entry_shape import summarize_entry_shape
    from .mapping_backfill import summarize_mapping_backfill

    summary.update(summarize_entry_shape(entry_roots, profile=profile))
    # C46: mapping keeps taking back what disposition finds; the count and the rated ones
    # travel with the deliverable, so "mapping froze" is a reading, not an assumption.
    summary.update(
        summarize_mapping_backfill(recorded, rated_units=unit_ratings_from_events(recorded))
    )
    return summary
