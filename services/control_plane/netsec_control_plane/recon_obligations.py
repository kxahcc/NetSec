"""The mapping layer turns observations into obligations (the coverage denominator).

This module is the missing half of coverage accounting.  Existing readings could
say "we discovered N endpoints and probed M"; they could not say *what work that
implies* or *what state each piece of work is in*.  A mapping run without a
denominator cannot answer "did we miss a whole surface?", which is how ten of
fifteen known modules stayed unrecorded while the process looked complete.

The module is pure: it reads already-recorded observations (crawler output,
surface model input points, web assessment endpoints/technologies) and returns
an :class:`~netsec_control_plane.obligations.ObligationLedger` for the ``recon``
domain plus the five mapping readings:

``asset/endpoint/input/fingerprint`` coverage and ``risk_rated_rate`` plus the
ranked ``target_set`` that the selection layer consumes.

Terminal-state discipline: a discovered unit is a *candidate*, so it starts
``pending``; it only becomes ``accepted`` when the caller can point at recorded
evidence for that unit (``evidence_by_unit``).  Nothing is ever invented: an
empty mapping run produces an empty ledger, not a guess.

Test file: ``tests/unit/test_recon_obligations.py``.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping, Sequence

from .endpoint_coverage import canonical_endpoint, discovered_endpoints, probed_endpoints
from .input_coverage import build_input_coverage
from .obligations import (
    STATUS_ACCEPTED,
    ObligationKey,
    ObligationLedger,
)
from .obligations import STATUS_NOT_ATTEMPTED

#: One mission handed its targets to the next lane (written by the control plane).  Units the
#: mapping layer enumerated but never fetched become terminal on it: the lane that fetches a
#: page is phase 2, so "handed to the host lane" is the honest state, and the gap stays named.
MISSION_HANDOFF_EVENT = "mission.handoff_recorded"


def _handed_off_units(events: Iterable[Any]) -> dict[str, dict[str, Any]]:
    """Host string -> the handoff that covers it."""

    by_host: dict[str, dict[str, Any]] = {}
    for event in events or ():
        event_type = str(
            getattr(event, "event_type", "")
            or (event.get("event_type") if isinstance(event, Mapping) else "")
            or ""
        )
        if event_type != MISSION_HANDOFF_EVENT:
            continue
        payload = (
            getattr(event, "payload", None) if not isinstance(event, Mapping) else event.get("payload")
        )
        if not isinstance(payload, Mapping):
            continue
        for host in payload.get("hosts") or ():
            text = str(host or "").strip().lower()
            if text:
                by_host[text] = dict(payload)
    return by_host

RECON_SCHEMA_VERSION = "netsec.recon_obligations/1"

#: Mapping obligations are *facts about the surface*, not vulnerabilities.
CLASS_ENDPOINT_EXISTS = "endpoint_exists"
#: The mapping phase's own fact about a unit it saw but did not fetch.  Fetching a
#: page is the disposition lane's work; "we saw it, we did not fetch it" is this
#: phase's *completed* statement, and it carries the gap as a name.
#: Why a second class: ``endpoint_exists`` was emitted for both "referenced" and
#: "fetched", so a unit nobody fetched sat ``pending`` until a verdict arrived for
#: work belonging to the next lane -- measured on
# eng_accept_20260917_dvwa_full_r22 (five such units, all
#: ``missing=[observation_not_recorded]``, keeping the close gate shut).
CLASS_ENDPOINT_REFERENCED = "endpoint_referenced"
CLASS_INPUT_EXISTS = "input_exists"
#: The same split for a named input point on a unit the phase never fetched.
CLASS_INPUT_REFERENCED = "input_referenced"
CLASS_ASSET_OWNERSHIP = "asset_ownership"
CLASS_SERVICE_OPEN = "service_open"
CLASS_COMPONENT_VERSION = "component_version"
CLASS_CREDENTIAL_AVAILABLE = "credential_available"

#: Every class above, in one place, for readers that have to tell a *fact about the
#: surface* from a vulnerability conclusion.  The console printed "已确认 74" over a run
#: whose accepted obligations were almost all ``endpoint_exists``/``input_exists``: "this
#: address exists" is a mapping fact, and counting it beside "SQL injection accepted" makes
#: one number say two things.  The strings stay in the constants above (their own module
#: owns them); this set is the index into them.
MAPPING_FACT_CLASSES: frozenset[str] = frozenset(
    {
        CLASS_ENDPOINT_EXISTS,
        CLASS_ENDPOINT_REFERENCED,
        CLASS_INPUT_EXISTS,
        CLASS_INPUT_REFERENCED,
        CLASS_ASSET_OWNERSHIP,
        CLASS_SERVICE_OPEN,
        CLASS_COMPONENT_VERSION,
        CLASS_CREDENTIAL_AVAILABLE,
    }
)

#: Risk levels the selection layer ranks on.  Anything else is "unrated".
RISK_RANK: dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1}
TARGET_SET_LEVELS: frozenset[str] = frozenset({"critical", "high", "medium"})


def _assessment_value(assessment: Any, *keys: str) -> tuple[str, ...]:
    """Strings from the first present key of a mapping/object assessment."""

    for key in keys:
        value = None
        if isinstance(assessment, Mapping):
            value = assessment.get(key)
        elif assessment is not None:
            value = getattr(assessment, key, None)
        if value is None:
            continue
        if isinstance(value, str):
            return (value.strip(),) if value.strip() else ()
        if isinstance(value, Iterable):
            rows: list[str] = []
            for item in value:
                if isinstance(item, Mapping):
                    text = str(item.get("name") or item.get("url") or item.get("value") or "").strip()
                else:
                    text = str(item).strip()
                if text:
                    rows.append(text)
            return tuple(rows)
    return ()


def _strings(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        value = [value]
    return tuple(str(item).strip() for item in (value or ()) if str(item).strip())


def _canonical_unit(value: Any) -> str:
    """Canonical form of a unit id, so caller-supplied keys join the ledger.

    Endpoint units are canonicalised the same way the coverage readings do it
    (lowercase host, no default port, no trailing slash); anything else is taken
    as written.  Without this, a caller passing ``http://h/a/`` would fail to rate
    the unit the ledger stores as ``http://h/a``.
    """

    text = str(value or "").strip()
    if not text:
        return ""
    return canonical_endpoint(text) if "://" in text else text


#: Keys a plain mapping may carry endpoints under, when no assessment object is
#: available (recorded payloads and tests both use this shape).
_ENDPOINT_KEYS: tuple[str, ...] = (
    "urls",
    "endpoints",
    "observed_paths",
    "api_endpoints",
    "admin_interfaces",
    "login_interfaces",
    "upload_endpoints",
)


def _endpoints_of(assessment: Any) -> dict[str, str]:
    """Canonical endpoint -> readable endpoint, from an object *or* a mapping."""

    found = dict(discovered_endpoints(assessment) or {})
    if found or not isinstance(assessment, Mapping):
        return found
    origin = ""
    for key in _ENDPOINT_KEYS:
        for value in _strings(assessment.get(key)):
            if "://" in value:
                origin = origin or _origin(value)
                break
        if origin:
            break
    for key in _ENDPOINT_KEYS:
        for value in _strings(assessment.get(key)):
            text = value
            if "://" not in text and origin and text.startswith("/"):
                text = f"{origin}{text}"
            canonical = canonical_endpoint(text)
            if canonical and canonical not in found:
                found[canonical] = text
    return found


def _origin(value: str) -> str:
    scheme, _, rest = value.partition("://")
    if not rest:
        return ""
    authority = rest.split("/", 1)[0]
    return f"{scheme}://{authority}" if scheme else ""


def build_recon_obligations(
    *,
    events: Sequence[Any] = (),
    assessment: Any = None,
    extra_urls: Iterable[str] = (),
    extra_inputs: Iterable[Mapping[str, Any]] = (),
    assets: Iterable[str] = (),
    services: Iterable[str] = (),
    components: Iterable[str] = (),
    credentials: Iterable[str] = (),
    evidence_by_unit: Mapping[str, Sequence[str]] | None = None,
    risk_by_unit: Mapping[str, str] | None = None,
) -> ObligationLedger:
    """One obligation per discovered unit, in the ``recon`` domain.

    ``evidence_by_unit`` maps a unit id (as it appears in the readings) to the
    recorded evidence references that ground it; units with evidence reach
    ``accepted``, everything else stays ``pending`` with a stated origin.
    """

    evidence = {
        _canonical_unit(unit): tuple(_strings(refs))
        for unit, refs in (evidence_by_unit or {}).items()
        if _canonical_unit(unit)
    }
    risk = {
        _canonical_unit(unit): str(level).strip().lower()
        for unit, level in (risk_by_unit or {}).items()
        if _canonical_unit(unit)
    }

    endpoints = _endpoints_of(assessment)
    endpoints.update(discovered_endpoints(assessment, events=events))
    # A probed endpoint is recorded work against it; keep the two sets distinct so
    # the denominator does not silently absorb "seen" into "done".
    probed = probed_endpoints(tuple(events) or ())
    inputs = build_input_coverage(
        tuple(events) or (), extra_urls=tuple(extra_urls), extra_inputs=tuple(extra_inputs)
    )

    items: list[dict[str, Any]] = []
    handed_off = _handed_off_units(tuple(events) or ())

    def _add(
        key: ObligationKey,
        *,
        origin: str,
        created_from: str = "",
        observed_refs: Sequence[str] = (),
    ) -> None:
        refs = (
            tuple(observed_refs)
            or evidence.get(key.unit_id)
            or evidence.get(created_from)
            or ()
        )
        unit = str(key.unit_id or "").lower()
        handoff = (
            next((payload for host, payload in handed_off.items() if host in unit), None)
            if not refs
            else None
        )
        # Two different "no evidence yet" situations, two different states: handed
        # to the next lane (a *decision*, so terminal) and nothing has looked at it
        # (an open obligation).  "This phase only referenced the unit" is a third
        # fact, but it is carried by the *class* (``endpoint_referenced`` /
        # ``input_referenced``) and only becomes terminal once a handoff is on
        # record: a run that fetched nothing and handed nothing off still owes the
        # fetch itself, and closing it here would let a mapping-only run report
        # done.
        if refs:
            status = STATUS_ACCEPTED
            missing: list[str] = []
            decided_by = "recon_observation"
        elif handoff:
            status = STATUS_NOT_ATTEMPTED
            missing = ["no_capability"]
            decided_by = "handoff"
        else:
            status = "pending"
            missing = ["observation_not_recorded"]
            decided_by = ""
        item: dict[str, Any] = {
            "key": key,
            "origin": origin,
            "created_from": created_from,
            "status": status,
            "evidence_refs": list(refs),
            "decided_by": decided_by,
            # "Seen but never fetched" is a gap with a name, not a silent zero.  When the
            # mission handed the unit to the next lane the state is terminal *and* still
            # named: the lane that fetches a page is phase 2, so `no_capability` plus the
            # handoff is the honest reading, and the gap stays in `gaps()`.
            "missing": missing,
            "risk_level": risk.get(key.unit_id, ""),
        }
        if handoff:
            runs = ", ".join(str(entry) for entry in (handoff.get("host_run_ids") or ()))
            item["reason"] = (
                "this mission handed the unit to the host lane for phase-2 validation "
                f"(host run {runs or 'unnamed'})"
            )
        items.append(item)

    for endpoint in sorted(endpoints):
        # A fetched endpoint's own obligation is emitted by the ``probed`` loop
        # below, where the request's artifact is the evidence.  A *referenced*
        # endpoint gets the mapping phase's class instead of a second
        # ``endpoint_exists`` that nobody will ever fetch on this lane.
        _add(
            ObligationKey.build(
                domain="recon",
                unit_kind="endpoint",
                claim_class=(
                    CLASS_ENDPOINT_EXISTS
                    if endpoint in probed
                    else CLASS_ENDPOINT_REFERENCED
                ),
                endpoint=endpoint,
            ),
            origin="enumeration",
            created_from=str(endpoints.get(endpoint) or ""),
        )
    input_rows = list(inputs.get("discovered") or ()) + list(inputs.get("untested") or ())
    tested_inputs = {
        (
            str(row.get("endpoint") or ""),
            str(row.get("method") or "GET").upper(),
            str(row.get("location") or "query").lower(),
            str(row.get("param") or row.get("name") or ""),
        ): row
        for row in inputs.get("tested") or ()
        if isinstance(row, Mapping)
    }
    for row in input_rows:
        if not isinstance(row, Mapping):
            continue
        _observed = str(row.get("observed_url") or "")
        _observed_endpoint = canonical_endpoint(_observed) if _observed else ""
        input_key = (
            str(row.get("endpoint") or ""),
            str(row.get("method") or "GET").upper(),
            str(row.get("location") or "query").lower(),
            str(row.get("param") or row.get("name") or ""),
        )
        tested_row = tested_inputs.get(input_key) or {}
        _add(
            ObligationKey.build(
                domain="recon",
                unit_kind="input",
                claim_class=(
                    CLASS_INPUT_EXISTS
                    if _observed_endpoint and _observed_endpoint in probed
                    else CLASS_INPUT_REFERENCED
                ),
                endpoint=str(row.get("endpoint") or ""),
                method=str(row.get("method") or "GET"),
                location=str(row.get("location") or "query"),
                name=str(row.get("param") or row.get("name") or ""),
            ),
            origin="enumeration",
            created_from=_observed,
            observed_refs=tuple(
                _strings(tested_row.get("evidence_refs"))
            ),
        )
    for unit in _strings(assets):
        _add(
            ObligationKey.build(
                domain="recon",
                unit_kind="asset",
                claim_class=CLASS_ASSET_OWNERSHIP,
                asset=unit,
            ),
            origin="enumeration",
        )
    for unit in _strings(services):
        _add(
            ObligationKey.build(
                domain="recon",
                unit_kind="service",
                claim_class=CLASS_SERVICE_OPEN,
                service=unit,
            ),
            origin="enumeration",
        )
    for unit in _strings(components) or _assessment_value(assessment, "technologies", "components"):
        _add(
            ObligationKey.build(
                domain="recon",
                unit_kind="component",
                claim_class=CLASS_COMPONENT_VERSION,
                component=unit,
            ),
            origin="enumeration",
        )
    for unit in _strings(credentials):
        _add(
            ObligationKey.build(
                domain="recon",
                unit_kind="credential",
                claim_class=CLASS_CREDENTIAL_AVAILABLE,
                credential=unit,
            ),
            origin="enumeration",
        )

    # A URL the run fetched is an observed unit: the request *is* the evidence that
    # the endpoint exists, and the artifact is what the verdict cites.  Counting probed
    # endpoints without letting them become obligations is how a run whose surface came
    # from its own requests produced an empty ledger -- a zero denominator and a
    # vacuous terminal rate.
    for endpoint in sorted(probed):
        _add(
            ObligationKey.build(
                domain="recon",
                unit_kind="endpoint",
                claim_class=CLASS_ENDPOINT_EXISTS,
                endpoint=endpoint,
            ),
            origin="observation",
            created_from=endpoint,
        )

    ledger = ObligationLedger.from_items(items)
    return ledger


def recon_summary(
    ledger: ObligationLedger,
    *,
    risk_by_unit: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """The five mapping readings plus the ranked target set.

    * ``endpoint_discovered`` / ``input_discovered`` / ``fingerprint_count`` /
      ``asset_count`` / ``service_count``: the denominator by unit kind (result
      readings);
    * ``risk_rated_count`` / ``risk_rated_rate``: how much of the surface has a
      risk level (a mapping deliverable, not a process metric);
    * ``target_set``: units at/above medium, ranked, for the selection layer.
    """

    by_kind: dict[str, int] = {}
    for record in ledger.records.values():
        by_kind[record.key.unit_kind] = by_kind.get(record.key.unit_kind, 0) + 1

    # Risk levels recorded on the obligations are the default; the parameter is an
    # override for callers that rate units after the ledger was built.
    risk = {
        record.key.unit_id: record.risk_level
        for record in ledger.records.values()
        if record.risk_level
    }
    risk.update(
        {
            _canonical_unit(unit): str(level).strip().lower()
            for unit, level in (risk_by_unit or {}).items()
            if _canonical_unit(unit)
        }
    )
    units = {record.key.unit_id for record in ledger.records.values()}
    rated = sorted(unit for unit in units if risk.get(unit) in RISK_RANK)
    target_set = [
        {"unit": unit, "risk_level": risk[unit], "rank": RISK_RANK[risk[unit]]}
        for unit in units
        if risk.get(unit) in TARGET_SET_LEVELS
    ]
    target_set.sort(key=lambda row: (-int(row["rank"]), str(row["unit"])))

    summary = dict(ledger.summarize())
    summary.update(
        {
            "schema_version": RECON_SCHEMA_VERSION,
            "unit_count": len(units),
            "by_unit_kind": by_kind,
            "asset_count": by_kind.get("asset", 0),
            "service_count": by_kind.get("service", 0),
            "endpoint_discovered": by_kind.get("endpoint", 0),
            "input_discovered": by_kind.get("input", 0),
            "fingerprint_count": by_kind.get("component", 0),
            "risk_rated_count": len(rated),
            "risk_unrated_count": len(units) - len(rated),
            "risk_rated_rate": round(len(rated) / len(units), 4) if units else 1.0,
            "target_set": target_set,
            "target_set_size": len(target_set),
        }
    )
    return summary
