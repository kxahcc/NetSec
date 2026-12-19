"""Obligation identity: the unit of accountable work (S1 skeleton).

An *obligation* is "something that must be decided" = one unit x one class.
This module is the identity layer for that, and nothing else:

* ``ObligationKey`` / ``obligation_id`` -- one deterministic, readable identity
  per (domain, unit, class), stable across runs.  Why: the same thing used to be
  written under three id spaces (``work_order:`` / ``agent_work_orders`` /
  ``l3_candidate_refs``), so a large share of recorded channels had no identity a
  verdict could attach to.  One identity space is the fix.
* ``ObligationLedger`` -- the countable denominator of coverage: every obligation
  must reach a terminal state, and a terminal state always has a ground.
* ``SelectionRecord`` -- the selection layer's decision (a *set* of targets),
  with duplicate-decision detection.
* ``obligations_from_hypotheses`` -- a hypothesis ledger is a legal *source* of
  obligations, never a replacement for them.

Terminal-state discipline is enforced on write: ``accepted`` without an evidence
reference, or ``refuted`` without a reproducible counterexample, is downgraded to
``inconclusive``; ``inconclusive`` and ``not_attempted`` must state a reason.

The module is pure: no IO, no configuration, no verdicts of its own.  Verdicts
stay in the judgement ledger; this layer owns identity and the obligation's
lifecycle, so the wiring step has exactly one identity to join on.

Test file: ``tests/unit/test_obligations.py``.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

from .claim_registry import is_registration_source
from .class_vocabulary import class_alias

STATUS_PENDING = "pending"
STATUS_ACCEPTED = "accepted"
STATUS_REFUTED = "refuted"
STATUS_INCONCLUSIVE = "inconclusive"
STATUS_NOT_ATTEMPTED = "not_attempted"

#: The claim-id scheme the obligation loop's own verdicts use.  A verdict written
#: by that loop is retried by that loop (it has a per-obligation attempt budget);
#: a verdict written by another judge belongs to *its* repair path.  Keeping the
#: two apart is what stops one unit x class from carrying two verdict records.
OBLIGATION_CLAIM_PREFIX = "obligation:"

#: The gap name the loop writes on the attempt that spends its budget.  It is what
#: makes an unsettled verdict *final*: without it, an unsettled obligation stays
#: open so the next attempt can be a second look instead of a resubmission.
MISSING_VERDICT_RETRY_BUDGET_EXHAUSTED = "verdict_retry_budget_exhausted"
#: What an open obligation is missing before anything has been tried on it.  Written as a
#: bare literal until now, which is why the console's copy contract never demanded a phrase
#: for it -- and the host page showed a bare `verdict` in the gap column.
MISSING_VERDICT = "verdict"

#: Why an obligation is closing without a conclusion: the engagement was retired while it
#: was still open, so nothing was left to drive it.  Written by the platform's own
#: ``obligations:record-gap`` door (never by a verdict), and named as a code because the
#: console words it -- a platform that wrote a sentence here would put English prose in a
#: Chinese console, which is the leak this vocabulary exists to close.
MISSING_NO_DRIVER_AT_RETIREMENT = "no_driver_at_retirement"
#: A Stage-1 web/recon obligation for the same target was handed to the
#: persistent Host session; when that run becomes terminal, the Stage-1 lane
#: must stop presenting the same question as live work.
MISSING_SUPERSEDED_BY_HOST_TARGET_LOOP = "superseded_by_host_target_loop"

#: The only statuses.  Four are terminal; ``pending`` is not.
OBLIGATION_STATUSES: tuple[str, ...] = (
    STATUS_PENDING,
    STATUS_ACCEPTED,
    STATUS_REFUTED,
    STATUS_INCONCLUSIVE,
    STATUS_NOT_ATTEMPTED,
)
TERMINAL_STATUSES: frozenset[str] = frozenset(
    {STATUS_ACCEPTED, STATUS_REFUTED, STATUS_INCONCLUSIVE, STATUS_NOT_ATTEMPTED}
)

MISSING_EVIDENCE_REF = "evidence_ref"
MISSING_COUNTEREXAMPLE = "counterexample"
MISSING_REASON = "reason"

#: Domains: ``recon`` is the mapping layer, the rest are disposition lanes.
DOMAINS: tuple[str, ...] = ("recon", "web", "host", "whitebox", "supply_chain", "identity")

#: Unit kinds: the observed structures of mapping/disposition, plus ``code_unit``
#: for the whitebox extension point.
UNIT_KINDS: tuple[str, ...] = (
    "asset",
    "service",
    "endpoint",
    "input",
    "component",
    "credential",
    "code_unit",
)

_DEFAULT_PORTS = {"http": "80", "https": "443"}


def _canonical_endpoint(value: Any) -> str:
    """One identity for one unit: the platform's canonical endpoint form.

    The unit is the *endpoint*, so the payload is not part of its identity: the
    parameter of an input point travels in the key's ``name``/``location``.  Keeping
    the query here was measured live to break the loop -- a hypothesis about
    ``/item`` and the judge's verdict about ``/item?id=1`` became two obligations, so
    the verdict could never close the obligation it was about ("the work was done and
    the ledger never noticed").

    This delegates to the same canonicalizer the coverage, grounding and hypothesis
    readers use (one fact, one form), then drops the default port, which those readers
    keep but identity must not: ``http://h:80/x`` and ``http://h/x`` are one unit.
    """

    from netsec_v2_contracts import canonical_endpoint as platform_endpoint

    canonical = platform_endpoint(str(value or ""))
    if not canonical:
        return ""
    scheme, _, rest = canonical.partition("://")
    authority, _, path = rest.partition("/")
    host, _, port = authority.partition(":")
    if port and port == _DEFAULT_PORTS.get(scheme):
        authority = host
    prefix = f"{scheme}://{authority}" if scheme else authority
    if not path or path == "/":
        return prefix
    return f"{prefix}/{path}"


def _token(value: Any) -> str:
    # ``:`` is the id's separator, so a token may not carry one: a component that
    # contained it would make ``key_from_obligation_id`` read the boundary in the
    # wrong place.  Unit ids are exempt -- they are the only part allowed to hold a
    # URL's ``:``, which is why they travel outside the fixed tail.
    return (
        str(value or "")
        .strip()
        .lower()
        .replace(" ", "_")
        .replace("-", "_")
        .replace(":", "_")
    )


def _class_token(value: Any) -> str:
    """The class part of an identity, canonicalised.

    A class spelled two ways is one obligation: ``information_disclosure`` and
    ``info_disclosure`` describe one question about one unit, and keeping them apart raised
    the denominator, asked the model the same thing twice and split one verdict over two
    identities.  The alias table is an identity helper, not a gate -- a well-formed class
    nobody has a canonical name for keeps the model's own spelling.
    """

    return _token(class_alias(value))


def is_surface_fact_class(value: Any) -> bool:
    """Whether a class names a fact about the surface rather than a weakness.

    Two families qualify: the vocabulary's observation categories (``technology``,
    ``login_interface``) and the mapping lane's own facts (``endpoint_exists``,
    ``input_referenced``).  Both are inventory: the run *did* establish them, and neither
    is a vulnerability conclusion, so a reader counting confirmations has to see them
    apart.  Imported lazily because ``recon_obligations`` imports this module.
    """

    from .class_vocabulary import is_surface_category
    from .recon_obligations import MAPPING_FACT_CLASSES

    key = _class_token(value)
    return bool(key) and (key in MAPPING_FACT_CLASSES or is_surface_category(key))


@dataclass(frozen=True)
class ObligationKey:
    """Identity of one obligation: domain + unit + class."""

    domain: str
    unit_kind: str
    unit_id: str
    claim_class: str
    method: str = ""
    location: str = ""
    name: str = ""

    @classmethod
    def build(
        cls,
        *,
        domain: str,
        unit_kind: str,
        claim_class: str,
        endpoint: str = "",
        asset: str = "",
        service: str = "",
        component: str = "",
        credential: str = "",
        code_unit: str = "",
        method: str = "",
        location: str = "",
        name: str = "",
    ) -> ObligationKey:
        kind = _token(unit_kind) or "endpoint"
        if kind not in UNIT_KINDS:
            kind = "endpoint"
        raw_unit = {
            "asset": asset or endpoint,
            "service": service or endpoint,
            "endpoint": endpoint,
            "input": endpoint,
            "component": component or endpoint,
            "credential": credential or endpoint,
            "code_unit": code_unit or endpoint,
        }[kind]
        unit_id = (
            _canonical_endpoint(raw_unit)
            if "://" in str(raw_unit)
            else str(raw_unit or "").strip()
        )
        return cls(
            domain=_token(domain) or "web",
            unit_kind=kind,
            unit_id=unit_id,
            claim_class=_class_token(claim_class),
            method=_token(method).upper(),
            location=_token(location),
            name=_token(name) if kind == "input" else "",
        )

    def as_parts(self) -> tuple[str, ...]:
        return (
            self.domain,
            self.unit_kind,
            self.unit_id,
            self.method,
            self.location,
            self.name,
            self.claim_class,
        )


def obligation_id(key: ObligationKey) -> str:
    """Deterministic, readable, cross-run reproducible obligation id.

    Cross-run stability is the base of the variance reading: two runs on the same
    target must produce the same obligation set, so a difference is attributable
    instead of random.
    """

    return "obligation:" + ":".join(key.as_parts())


#: The four colon-free fields that always close an obligation id.  Parsing reads
#: them off the right, so the unit id -- the only part that may contain the
#: separator, because it can be a URL or ``host:port`` -- can sit anywhere in the
#: middle without making the boundary ambiguous.
_TAIL_FIELDS = 4


def key_from_obligation_id(value: str) -> ObligationKey | None:
    """Read an obligation id back into its key, or ``None`` if it is not one.

    The reverse of :func:`obligation_id`.  It exists so a verdict that already
    carries an obligation id does not have to be *re-derived* into a second,
    possibly different, obligation: the id it echoes is the identity, and the
    reader takes it as given.  Anything that is not an obligation id returns
    ``None``, which leaves the caller's own derivation in charge for foreign
    claims (a judge that names its own channel, a model that invents a name).
    """

    text = str(value or "").strip()
    if not text.startswith(OBLIGATION_CLAIM_PREFIX):
        return None
    parts = text[len(OBLIGATION_CLAIM_PREFIX) :].split(":")
    if len(parts) < 2 + _TAIL_FIELDS:
        return None
    domain, unit_kind = parts[0], parts[1]
    method, location, name, claim_class = parts[-_TAIL_FIELDS:]
    unit_id = ":".join(parts[2 : len(parts) - _TAIL_FIELDS])
    if not domain or unit_kind not in UNIT_KINDS or not claim_class:
        return None
    if not unit_id:
        return None
    return ObligationKey(
        domain=domain,
        unit_kind=unit_kind,
        unit_id=unit_id,
        claim_class=_class_token(claim_class),
        method=method,
        location=location,
        name=name,
    )


def channel_key(
    *,
    url: str,
    method: str = "",
    param: str = "",
    location: str = "",
    category: str = "",
    domain: str = "",
) -> ObligationKey:
    """The obligation identity of a validation channel: one unit x one class.

    This is the single place a *channel* becomes an identity, so the channel the
    model validates, the verdict it writes, and the obligation the ledger counts
    are one name rather than three.  An input point (a named parameter or a
    location such as ``body``) is its own unit: two parameters on one URL are two
    units, which is what makes "which input point is untested" answerable.  A
    channel that names no input point is the endpoint itself.
    """

    endpoint = str(url or "").strip()
    param = str(param or "").strip()
    location = str(location or "").strip()
    lane = _token(domain) or ("web" if "://" in endpoint else "host")
    if param or location:
        return ObligationKey.build(
            domain=lane,
            unit_kind="input",
            claim_class=category,
            endpoint=endpoint,
            method=method or "GET",
            location=location or "query",
            name=param,
        )
    return ObligationKey.build(
        domain=lane,
        unit_kind="endpoint",
        claim_class=category,
        endpoint=endpoint,
    )


@dataclass
class ObligationRecord:
    """One obligation's current state (terminal semantics: see module docstring)."""

    obligation_id: str
    key: ObligationKey
    status: str = STATUS_PENDING
    evidence_refs: tuple[str, ...] = ()
    missing: tuple[str, ...] = ()
    reason: str = ""
    counterexample: Mapping[str, Any] | None = None
    origin: str = "enumeration"
    created_from: str = ""
    hypothesis_id: str = ""
    selection_id: str = ""
    decided_by: str = ""
    risk_level: str = ""
    #: True while this obligation's own verdict loop still owes it an attempt.
    #: Distinct from ``status``: the verdict that came back is real and published
    #: (``inconclusive`` with its gap), but it is not *final* -- the loop will hand
    #: the model its own previous answer and ask again, up to its attempt budget,
    #: and the write that spends the budget carries the marker that ends it.
    retry_open: bool = False
    history: tuple[Mapping[str, Any], ...] = field(default_factory=tuple)

    @property
    def terminal(self) -> bool:
        """True when nothing will be asked about this unit x class again."""

        if self.retry_open:
            return False
        return self.status in TERMINAL_STATUSES

    def to_payload(self) -> dict[str, Any]:
        return {
            "obligation_id": self.obligation_id,
            "domain": self.key.domain,
            "unit_kind": self.key.unit_kind,
            "unit_id": self.key.unit_id,
            "method": self.key.method,
            "location": self.key.location,
            "name": self.key.name,
            "class": self.key.claim_class,
            "status": self.status,
            "evidence_refs": list(self.evidence_refs),
            "missing": list(self.missing),
            "reason": self.reason,
            "origin": self.origin,
            "created_from": self.created_from,
            "hypothesis_id": self.hypothesis_id,
            "selection_id": self.selection_id,
            "decided_by": self.decided_by,
            "risk_level": self.risk_level,
        }


def _strings(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        value = [value]
    return tuple(str(item).strip() for item in (value or ()) if str(item).strip())


def _record_from_item(item: Mapping[str, Any]) -> ObligationRecord:
    """Write one obligation, enforcing the terminal-state discipline on the way in.

    * ``accepted`` without an evidence reference -> downgraded to ``inconclusive``
      (without evidence it is not a confirmation);
    * ``refuted`` without a reproducible counterexample -> downgraded to
      ``inconclusive`` (not-reproduced is not refutation);
    * ``inconclusive`` / ``not_attempted`` without a reason -> ``missing=[reason]``.
    """

    key_value = item.get("key")
    if isinstance(key_value, ObligationKey):
        key = key_value
    else:
        raise TypeError("obligation item must carry an ObligationKey under 'key'")

    status = _token(item.get("status") or STATUS_PENDING)
    if status not in OBLIGATION_STATUSES:
        status = STATUS_PENDING
    evidence_refs = _strings(item.get("evidence_refs") or item.get("evidence"))
    missing = list(_strings(item.get("missing")))
    reason = str(item.get("reason") or "").strip()
    counterexample = item.get("counterexample")
    counterexample = (
        dict(counterexample)
        if isinstance(counterexample, Mapping) and counterexample
        else None
    )

    if status == STATUS_ACCEPTED and not evidence_refs:
        status = STATUS_INCONCLUSIVE
        missing.append(MISSING_EVIDENCE_REF)
    if status == STATUS_REFUTED and counterexample is None:
        status = STATUS_INCONCLUSIVE
        missing.append(MISSING_COUNTEREXAMPLE)
    if status in {STATUS_INCONCLUSIVE, STATUS_NOT_ATTEMPTED} and not reason:
        missing.append(MISSING_REASON)
    if status == STATUS_PENDING and not missing:
        # "Not judged yet" is the gap, stated in the same vocabulary the
        # completion gate uses, so the ledger and the gate never disagree about
        # what an open obligation is missing.
        missing.append(MISSING_VERDICT)

    return ObligationRecord(
        obligation_id=obligation_id(key),
        key=key,
        status=status,
        evidence_refs=evidence_refs,
        missing=tuple(dict.fromkeys(missing)),
        reason=reason,
        counterexample=counterexample,
        origin=str(item.get("origin") or "enumeration").strip() or "enumeration",
        created_from=str(item.get("created_from") or "").strip(),
        hypothesis_id=str(item.get("hypothesis_id") or "").strip(),
        selection_id=str(item.get("selection_id") or "").strip(),
        decided_by=str(item.get("decided_by") or "").strip(),
        risk_level=str(item.get("risk_level") or "").strip().lower(),
        retry_open=bool(item.get("retry_open")),
    )


def merge_records(previous: ObligationRecord, incoming: ObligationRecord) -> ObligationRecord:
    """Later facts refine; the highest authority keeps the status.

    Two rules, in this order:

    * a terminal state is never undone by a later ``pending`` -- the run has already
      answered this unit x class;
    * when *both* sides are terminal, the side that is allowed to conclude keeps the
      status (see :data:`_TERMINAL_AUTHORITY`).  The other side still contributes what it
      knows -- evidence references, a hypothesis id, a risk level -- but its own gap is
      not written onto a conclusion it did not reach.
    """

    if previous.terminal and not incoming.terminal:
        return previous

    winner, loser = incoming, previous
    if previous.terminal and incoming.terminal:
        previous_rank = _TERMINAL_AUTHORITY.get(previous.origin, _DEFAULT_TERMINAL_AUTHORITY)
        incoming_rank = _TERMINAL_AUTHORITY.get(incoming.origin, _DEFAULT_TERMINAL_AUTHORITY)
        if previous_rank > incoming_rank:
            winner, loser = previous, incoming

    merged = winner
    merged.history = (*previous.history, previous.to_payload())
    merged.evidence_refs = tuple(
        dict.fromkeys((*previous.evidence_refs, *incoming.evidence_refs))
    )
    merged.missing = (
        winner.missing
        if previous.terminal and incoming.terminal
        else (tuple(dict.fromkeys((*previous.missing, *incoming.missing))) if incoming.terminal else incoming.missing)
    )
    merged.hypothesis_id = incoming.hypothesis_id or previous.hypothesis_id
    merged.selection_id = incoming.selection_id or previous.selection_id
    merged.created_from = winner.created_from or loser.created_from
    merged.reason = winner.reason or loser.reason
    merged.counterexample = winner.counterexample or loser.counterexample
    merged.risk_level = winner.risk_level or loser.risk_level
    # The retry window belongs to the obligation, not to whichever source
    # contributed last: a later source describing the same unit x class must not
    # silently close it.  Measured on eng_probe_20260918_s18 -- the six
    # obligations the verdict loop left unsettled came from a hypothesis-sourced
    # record merged in after the verdict, and without this the window the loop
    # needs to ask again disappeared.  Only a terminal write (the budget-spent
    # verdict) clears it.
    _settled = incoming.status in {STATUS_ACCEPTED, STATUS_REFUTED} or (
        MISSING_VERDICT_RETRY_BUDGET_EXHAUSTED in tuple(incoming.missing or ())
    )
    merged.retry_open = (
        False
        if _settled
        else bool(incoming.retry_open) or bool(previous.retry_open)
    )
    return merged


@dataclass
class ObligationLedger:
    """Obligation ledger: one identity, a countable denominator, mandatory closure.

    The verdict itself stays in the judgement ledger; this ledger owns identity
    and lifecycle, and is the thing every other reading joins on.
    """

    records: dict[str, ObligationRecord] = field(default_factory=dict)

    @classmethod
    def from_items(cls, items: Iterable[Mapping[str, Any]]) -> ObligationLedger:
        ledger = cls()
        for item in items or ():
            if not isinstance(item, Mapping):
                continue
            incoming = _record_from_item(item)
            previous = ledger.records.get(incoming.obligation_id)
            ledger.records[incoming.obligation_id] = (
                merge_records(previous, incoming) if previous is not None else incoming
            )
        return ledger

    @property
    def total(self) -> int:
        return len(self.records)

    def record_for(self, key: ObligationKey) -> ObligationRecord | None:
        return self.records.get(obligation_id(key))

    def open_records(self) -> tuple[ObligationRecord, ...]:
        return tuple(record for record in self.records.values() if not record.terminal)

    def gaps(self) -> tuple[dict[str, Any], ...]:
        """Not-terminal plus terminal-with-``missing``: the source of "what is left".

        This is what the report's coverage-gap section reads, so an unfinished
        obligation can never disappear silently.
        """

        rows: list[dict[str, Any]] = []
        for record in self.records.values():
            if record.terminal and not record.missing:
                continue
            rows.append(
                {
                    "obligation_id": record.obligation_id,
                    "status": record.status,
                    "domain": record.key.domain,
                    "class": record.key.claim_class,
                    "unit": record.key.unit_id,
                    "missing": list(record.missing),
                    "reason": record.reason,
                }
            )
        return tuple(rows)

    def summarize(self) -> dict[str, Any]:
        """Result readings only: a process reading may never stand in for these."""

        by_domain: dict[str, int] = {}
        by_class: dict[str, int] = {}
        terminal_by_status: dict[str, int] = {}
        by_origin: dict[str, int] = {}
        accepted_fact_by_class: dict[str, int] = {}
        accepted_conclusion_by_class: dict[str, int] = {}
        terminal = 0
        for record in self.records.values():
            by_domain[record.key.domain] = by_domain.get(record.key.domain, 0) + 1
            by_class[record.key.claim_class] = by_class.get(record.key.claim_class, 0) + 1
            by_origin[record.origin] = by_origin.get(record.origin, 0) + 1
            if record.terminal:
                terminal += 1
                terminal_by_status[record.status] = (
                    terminal_by_status.get(record.status, 0) + 1
                )
            if record.status == STATUS_ACCEPTED:
                bucket = (
                    accepted_fact_by_class
                    if is_surface_fact_class(record.key.claim_class)
                    else accepted_conclusion_by_class
                )
                bucket[record.key.claim_class] = bucket.get(record.key.claim_class, 0) + 1
        total = self.total
        return {
            "schema_version": "netsec.obligations/1",
            "obligation_total": total,
            "open_obligation_count": total - terminal,
            "obligation_terminal_rate": round(terminal / total, 4) if total else 1.0,
            "terminal_by_status": terminal_by_status,
            "by_domain": by_domain,
            "by_class": by_class,
            "by_origin": by_origin,
            "gap_count": len(self.gaps()),
            # "Accepted" counts two different things: a fact about the surface (this
            # endpoint exists, this input point was seen) and a conclusion about a class.
            # Printed as one number, an operator reads the mapping lane's inventory as
            # confirmed vulnerabilities -- measured on the first full acceptance run, where
            # the console's "已确认 75" was 71 mapping facts and 4 class conclusions.
            "accepted_surface_fact_count": sum(accepted_fact_by_class.values()),
            "accepted_class_conclusion_count": sum(accepted_conclusion_by_class.values()),
            "accepted_surface_fact_by_class": accepted_fact_by_class,
            "accepted_class_conclusion_by_class": accepted_conclusion_by_class,
        }


@dataclass(frozen=True)
class SelectionRecord:
    """One decision of the selection layer: a *set* of targets, not one target.

    Why: a single run once recorded two ``targets.selected`` events -- one from the
    open-mode fallback, one from the handoff builder -- so no reader could say
    which decision was real.  Same batch + same lanes, neither superseding the
    other, is now a detectable duplicate.
    """

    selection_id: str
    targets: tuple[str, ...]
    lanes: tuple[str, ...]
    reason: str
    source: str = "auto"
    operator_id: str = ""
    supersedes: str = ""

    @classmethod
    def build(
        cls,
        *,
        targets: Sequence[str],
        lanes: Sequence[str],
        reason: str,
        source: str = "auto",
        operator_id: str = "",
        supersedes: str = "",
    ) -> SelectionRecord:
        normalized_targets = tuple(
            sorted({str(item).strip() for item in targets or () if str(item).strip()})
        )
        normalized_lanes = tuple(
            sorted({_token(item) for item in lanes or () if _token(item)})
        )
        digest = hashlib.sha1(
            ("|".join(normalized_targets) + "#" + "|".join(normalized_lanes)).encode("utf-8")
        ).hexdigest()[:16]
        return cls(
            selection_id=f"selection:{digest}",
            targets=normalized_targets,
            lanes=normalized_lanes,
            reason=str(reason or "").strip(),
            source=_token(source) or "auto",
            operator_id=str(operator_id or "").strip(),
            supersedes=str(supersedes or "").strip(),
        )

    def is_duplicate_of(self, other: SelectionRecord) -> bool:
        """Same batch + same lanes, neither superseding => duplicate decision."""

        if not isinstance(other, SelectionRecord):
            return False
        if self.supersedes or other.supersedes:
            return False
        return self.targets == other.targets and self.lanes == other.lanes

    def to_payload(self) -> dict[str, Any]:
        return {
            "selection_id": self.selection_id,
            "targets": list(self.targets),
            "lanes": list(self.lanes),
            "reason": self.reason,
            "source": self.source,
            "operator_id": self.operator_id,
            "supersedes": self.supersedes,
        }


def obligations_from_judgements(
    judgement_ledger: Any,
    *,
    domain: str = "",
) -> ObligationLedger:
    """Adopt the verdicts an existing judgement ledger already holds.

    The obligation ledger must never become a *second* place where a verdict
    lives: this adapter reads the judgement records and expresses each one as an
    obligation, so the disposition layer and the judge share one state.

    Only finding-kind claims become disposition obligations (a vulnerability
    claim is what must be decided); mapping obligations come from the
    observations, and observations are not findings.  Records without a class or
    a target cannot form an obligation identity and are skipped -- an
    unidentifiable verdict is a gap the judge's own contract already names.

    ``domain`` overrides the inferred lane (``web`` for URL-shaped targets,
    otherwise ``host``).
    """

    records = getattr(judgement_ledger, "records", None)
    if not isinstance(records, Mapping):
        return ObligationLedger()

    items: list[dict[str, Any]] = []
    for claim_id, record in records.items():
        kind = str(getattr(record, "claim_kind", "") or "")
        if kind != "finding":
            continue
        claim_class = getattr(record, "claim_class", "") or ""
        target = str(getattr(record, "target", "") or "").strip()
        if not claim_class or not target:
            continue
        # A verdict that already carries the obligation's own id *is* that
        # obligation: re-deriving a key from class+target would name the same work
        # a second time, and the two names disagree whenever the unit is an input
        # point (the target is the endpoint; the parameter is not in it).  The id
        # wins over the caller's ``domain`` override for the same reason -- a
        # forced lane that renamed the work is how one thing became two.
        key = key_from_obligation_id(str(claim_id)) or ObligationKey.build(
            domain=domain or ("web" if "://" in target else "host"),
            unit_kind="endpoint" if "://" in target else "service",
            claim_class=claim_class,
            endpoint=target,
        )
        status = str(getattr(record, "status", STATUS_PENDING) or STATUS_PENDING)
        missing_of_record = list(getattr(record, "missing", ()) or ())
        retry_open = False
        if status == STATUS_NOT_ATTEMPTED and is_registration_source(
            getattr(record, "source", "")
        ):
            # A channel registration is the *birth* of a claim, not a decision
            # about it (review 01 decision 5: every opening gets a record at
            # birth).  Adopting that birth notice as a terminal obligation is how
            # a run reads as finished with channels nobody ever judged: measured
            # on eng_accept_20260917_dvwa_full_r22, 7 finding claims carried
            # ``source=..._channel_registration`` with ``missing=[platform_judgement]``,
            # formed obligations, and still left ``open_obligation_count = 0`` --
            # so the loop had no work and nothing was ever judged.  Only a status
            # a judge wrote may close this obligation; the birth notice leaves it
            # open, carrying the ledger's own reason.
            retry_open = True
        elif (
            # The *effective* status is what matters: ``_record_from_item``
            # downgrades a refutation that arrived without its counterexample to
            # ``inconclusive``, and that downgrade is a request for the missing
            # half, not a conclusion.  Measured on eng_probe_20260918_s18: three
            # of the loop's own verdicts were ``refuted`` with no counterexample,
            # landed as terminal ``inconclusive``, and the model was never asked
            # for the half that would have settled them.
            (
                status in {STATUS_INCONCLUSIVE, STATUS_NOT_ATTEMPTED}
                or (status == STATUS_REFUTED and not getattr(record, "counterexample", None))
            )
            and str(claim_id).startswith(OBLIGATION_CLAIM_PREFIX)
            and MISSING_VERDICT_RETRY_BUDGET_EXHAUSTED not in missing_of_record
        ):
            # The obligation loop's own unsettled verdict, with retries left.  The
            # design is three attempts per obligation and the
            # budget-spending attempt is the terminal write; measured on
            # eng_probe_20260918_s18 and eng_accept_20260917_dvwa_full_r22, every
            # unsettled obligation was terminal at one or two attempts and
            # ``verdict_retry_budget_exhausted`` never appeared once, i.e. attempts
            # 2 and 3 were unreachable.  Keeping it open is what makes the second
            # and third attempts happen at all; the marker is what ends them.
            retry_open = True
        items.append(
            {
                "key": key,
                "origin": "judgement",
                "created_from": str(claim_id),
                "status": status,
                "retry_open": retry_open,
                "evidence_refs": list(getattr(record, "evidence_refs", ()) or ()),
                "missing": list(getattr(record, "missing", ()) or ()),
                "reason": str(getattr(record, "reason", "") or ""),
                "decided_by": str(getattr(record, "node_id", "") or ""),
                # the counterexample is what makes a refutation a refutation, so
                # it travels with the verdict.  Dropping it here left "refuted" unable
                # to survive the adoption and downgraded every real refutation.
                "counterexample": getattr(record, "counterexample", None),
            }
        )
    return ObligationLedger.from_items(items)


#: The event the platform already records when targets are chosen for disposition.
SELECTION_EVENT_TYPE = "targets.selected"


def _event_type_of(event: Any) -> str:
    if isinstance(event, Mapping):
        return str(event.get("event_type") or "")
    return str(getattr(event, "event_type", "") or "")


def _event_payload(event: Any) -> Mapping[str, Any]:
    payload: Any = None
    if isinstance(event, Mapping):
        payload = event.get("payload")
    else:
        payload = getattr(event, "payload", None)
    return payload if isinstance(payload, Mapping) else {}


def selections_from_events(events: Iterable[Any]) -> dict[str, Any]:
    """Read the recorded target-selection decisions and flag duplicate decisions.

    The platform already writes a selection event; this adapter reads it (no new
    store) and answers the one question that used to be unanswerable: *was the
    same batch of targets decided twice?*  Two decisions over the same target set
    and lanes, neither superseding the other, are a defect -- a run must decide a
    batch once, and may append a later decision only by superseding.
    """

    selections: list[SelectionRecord] = []
    duplicates: list[dict[str, Any]] = []
    for event in events or ():
        if _event_type_of(event) != SELECTION_EVENT_TYPE:
            continue
        payload = _event_payload(event)
        targets = _strings(
            payload.get("asset_ids") or payload.get("targets") or payload.get("selected")
        )
        lanes = _strings(payload.get("lanes") or payload.get("lane") or payload.get("mode"))
        if not targets:
            continue
        record = SelectionRecord.build(
            targets=targets,
            lanes=lanes,
            reason=str(payload.get("reason") or payload.get("selection_reason") or ""),
            source=str(payload.get("source") or ("operator" if payload.get("operator_id") else "auto")),
            operator_id=str(payload.get("operator_id") or ""),
            supersedes=str(payload.get("supersedes") or ""),
        )
        for earlier in selections:
            if record.is_duplicate_of(earlier):
                duplicates.append(
                    {
                        "selection_id": record.selection_id,
                        "duplicates_selection_id": earlier.selection_id,
                        "targets": list(record.targets),
                        "reason": record.reason,
                    }
                )
                break
        selections.append(record)
    return {
        "schema_version": "netsec.selections/1",
        "selection_count": len(selections),
        "selections": [record.to_payload() for record in selections],
        "duplicate_count": len(duplicates),
        "duplicates": duplicates,
    }


def selection_records(events: Iterable[Any]) -> tuple[SelectionRecord, ...]:
    """The recorded target-selection decisions, as records (read-only)."""

    records: list[SelectionRecord] = []
    for event in events or ():
        if _event_type_of(event) != SELECTION_EVENT_TYPE:
            continue
        payload = _event_payload(event)
        targets = _strings(
            payload.get("asset_ids") or payload.get("targets") or payload.get("selected")
        )
        if not targets:
            continue
        records.append(
            SelectionRecord.build(
                targets=targets,
                lanes=_strings(payload.get("lanes") or payload.get("lane") or payload.get("mode")),
                reason=str(payload.get("reason") or ""),
                source=str(payload.get("source") or "auto"),
                operator_id=str(payload.get("operator_id") or ""),
                supersedes=str(payload.get("supersedes") or ""),
            )
        )
    return tuple(records)


def existing_selection_for(
    events: Iterable[Any],
    *,
    targets: Sequence[str],
    lanes: Sequence[str] = (),
) -> SelectionRecord | None:
    """The decision already recorded for this exact batch, if there is one.

    The write side uses it to refuse a second decision over the same batch: a
    run decides a batch once, and a later decision may only *supersede* it.  Two
    decisions over the same batch made a run's target list unreadable -- no
    reader could say which one was real -- so the second write is a contract
    violation, not a duplicate record.
    """

    wanted = SelectionRecord.build(targets=targets, lanes=lanes, reason="")
    if not wanted.targets:
        return None
    for record in selection_records(events):
        if wanted.is_duplicate_of(record):
            return record
    return None


#: Hypothesis lifecycle -> obligation status.  "Refuted" only carries over when the
#: hypothesis records evidence; otherwise it is an unresolved attempt, not a proof
#: that the class is absent.
#: A hypothesis is the model *proposing* something, never a conclusion about the target,
#: so no hypothesis status may end an obligation.  This map used to promote the model's
#: own ``confirmed`` / ``refuted`` to a verdict -- and because a hypothesis record usually
#: carries no evidence, the promotion was immediately downgraded by
#: :func:`_record_from_item` to ``inconclusive`` + ``missing=[evidence_ref]``, which is a
#: *terminal* record.  Merged in after the judge's row (the merge order puts hypotheses
#: last) and terminal as well, it overwrote the verdict.  Measured on
#: ``eng_accept_20260919_dvwa_full_r23``: a SQL injection the judge accepted with a UNION
#: readback of the database (`First name: app@localhost / Surname: 10.1.26-MariaDB...`)
#: appeared on every surface -- obligation board, report, acceptance pack -- as "never
#: confirmed".  The hypothesis ledger keeps its own lifecycle; this layer only records
#: that the proposal exists.
_HYPOTHESIS_STATUS_MAP: dict[str, str] = {
    "proposed": STATUS_PENDING,
    "testing": STATUS_PENDING,
    "confirmed": STATUS_PENDING,
    "refuted": STATUS_PENDING,
    "abandoned": STATUS_PENDING,
    "dropped": STATUS_PENDING,
}

#: Who may end an obligation when two sources both hold a terminal state for it.  The
#: judge's verdict outranks the mapping layer's own observation, which outranks a
#: proposal or an intel hint.  Without an order, whichever source was merged last decided
#: the status -- and the merge order is ``(recon, judgements, hypotheses, intel)``.
_TERMINAL_AUTHORITY: dict[str, int] = {
    "judgement": 3,
    "observation": 2,
    "enumeration": 2,
    "selection": 2,
    "intel": 1,
    "hypothesis": 0,
}
_DEFAULT_TERMINAL_AUTHORITY = 2


def obligations_from_hypotheses(hypothesis_ledger: Any, *, domain: str = "") -> ObligationLedger:
    """Adopt the hypotheses' lifecycle as obligations (a legal source, not a store).

    A hypothesis is how the model proposes something the enumeration did not
    reach; each (unit x class) it names becomes an obligation that must reach a
    terminal state.  The hypothesis ledger stays the record of *why* the idea
    existed; this adapter only expresses it in the obligation identity space.
    """

    records = getattr(hypothesis_ledger, "records", None)
    if not isinstance(records, Mapping):
        return ObligationLedger()
    items: list[dict[str, Any]] = []
    for hypothesis_id, record in records.items():
        claim_class = str(getattr(record, "claim_class", "") or "").strip()
        target = str(getattr(record, "target_binding", "") or "").strip()
        if not claim_class or not target:
            continue
        status = str(getattr(record, "status", "") or "proposed").strip().lower()
        is_url = "://" in target
        key = ObligationKey.build(
            domain=domain or ("web" if is_url else "host"),
            unit_kind="endpoint" if is_url else "service",
            claim_class=claim_class,
            endpoint=target,
        )
        items.append(
            {
                "key": key,
                "origin": "hypothesis",
                "hypothesis_id": str(hypothesis_id),
                "created_from": str(hypothesis_id),
                "status": _HYPOTHESIS_STATUS_MAP.get(status, STATUS_PENDING),
                "evidence_refs": list(getattr(record, "evidence_refs", ()) or ()),
                "reason": str(getattr(record, "reason", "") or ""),
                "decided_by": "hypothesis_ledger",
            }
        )
    return ObligationLedger.from_items(items)
