"""Declared claim facts: what the orchestrator *opened*, as structured data.

Two design decisions need the same two answers out of the event stream
(review 01 decision 5 -- one ledger keyed by ``channel + class``; review 03
§4.3 -- coverage units):

* **which claims were opened**, so every channel can be looked up in the single
  ledger from the moment it exists instead of being an unjudged blind spot; and
* **what each claim is about** (category, target), as *declared by the producer
  that opened it*.

Before this module the second answer was parsed out of the id string:
``workspace_state._category_for_ref`` held a 30-entry token table that mapped
``work_order:wo-info-disclosure-root-redirect`` to ``open_redirect`` purely
because the substring ``redirect`` appears in it, and mapped every id it did not
recognise to ``other``.  That is the same defect class the hint vocabulary was
deleted for -- a *name* deciding a class -- and it leaked into a criterion:
renaming a claim silently changed how deeply it was required to be validated.

The only sources here are the structured objects the producers already write
into the same payload (``metadata.agent_work_orders`` and friends).  Nothing in
this module inspects a name, and an id with no declared facts stays
``unclassified`` until a model or a structured signal says otherwise.
"""

from __future__ import annotations

import re

from typing import Any, Iterable, Mapping

from .class_vocabulary import is_vulnerability_class, normalize_class_token

#: Ref lists that *open* an attack channel.  Single source of truth: the
#: workspace projection seeds channels from exactly these keys and the ledger
#: registers a claim for every id it finds, so the two cannot drift apart.
CHANNEL_REF_KEYS: tuple[str, ...] = (
    "work_order_refs",
    "attack_work_order_refs",
    "l3_candidate_refs",
    "candidate_finding_refs",
    "poc_strategy_refs",
)

#: Ref lists that record a surface observation which still becomes a channel
#: (reachability/access of an endpoint), so the ledger must cover them too.
SURFACE_REF_KEYS: tuple[str, ...] = ("web_existence_refs", "web_access_refs")

REGISTERED_REF_KEYS: tuple[str, ...] = CHANNEL_REF_KEYS + SURFACE_REF_KEYS

#: Proof refs.  A proof reference is not a registration: it says "this validated
#: something", so the claim it concerns is recorded as *declared but not judged*
#: until a platform judgement accepts it (only the Judge may write `accepted`).
PROOF_REF_KEYS: tuple[str, ...] = (
    "command_primitive_refs",
    "l4_control_refs",
    "l5_impact_refs",
)

#: Ledger terminal vocabulary the *projection* may write.  `accepted` is absent
# on purpose: acceptance belongs to a platform judgement, never to
#: a projection reading a model's own wording.
DECLARED_NOT_ATTEMPTED = "not_attempted"
DECLARED_NEEDS_EVIDENCE = "needs_evidence"
DECLARED_INCONCLUSIVE = "inconclusive"
DECLARED_REFUTED = "refuted"

#: The category a claim carries when nothing structured declared one.  Explicit
#: and countable: "we opened this and nobody classified it yet" is a fact worth
#: seeing, unlike a guess derived from the id.
UNCLASSIFIED = "unclassified"

#: Suffix of the ledger ``source`` written for an opening.  Consumers use it to
#: tell "the orchestrator opened this" apart from "a judge decided this", which
#: is the difference between bookkeeping and a verdict.
REGISTRATION_SOURCE_SUFFIX = "channel_registration"


def registration_source(event_type: str) -> str:
    return f"{event_type}:{REGISTRATION_SOURCE_SUFFIX}"


def is_registration_source(source: Any) -> bool:
    return str(source or "").endswith(REGISTRATION_SOURCE_SUFFIX)

#: Keys on a proof object that name the channel the proof validates.  This is
#: the structured substitute for a "same class word" match: the model says which
#: channel it is about instead of the platform guessing from text.
PROOF_CHANNEL_BINDING_KEYS: tuple[str, ...] = (
    "channel_id",
    "channel_finding_id",
    "control_channel",
    "finding_id",
    "channel",
)

#: Proof objects whose declared channel binding closes a channel.  Mirrors the
#: accepted shapes of the command-primitive / L4 / L5 workbenches.
PROOF_OBJECT_KEYS: tuple[str, ...] = (
    "command_primitives",
    "command_primitive_proofs",
    "control_validations",
    "l4_controls",
    "impact_validations",
    "l5_impacts",
)

#: ``(container, list key)`` pairs holding the *objects* a producer emitted.
#: These mirror the key lists ``runner_helpers._structured_refs_from_response``
#: reads when it turns objects into refs, which is what makes an object's id and
#: the ref the same string.
_DECLARED_OBJECT_SOURCES: tuple[tuple[str, str], ...] = (
    ("body", "attack_channels"),
    ("body", "candidates"),
    ("body", "candidate_findings"),
    ("body", "l3_candidates"),
    ("body", "validation_results"),
    ("body", "work_orders"),
    ("body", "attack_work_orders"),
    ("body", "hypotheses"),
    ("body", "obligations"),
    # The declaring part of a ref *object* the producer kept (runner_helpers
    # ._structured_refs_from_response).  r19 declared its classes only inside ref
    # objects, so without this the id survives the ref and the class does not.
    ("body", "declared_claim_objects"),
    ("metadata", "agent_work_orders"),
    ("metadata", "agent_hypotheses"),
    ("metadata", "candidate_findings"),
    ("metadata", "declared_claim_objects"),
)

#: Id resolution mirrors ``runner_helpers._refs_from_object_list`` so an object
#: and its ref resolve to the same string.
_ID_KEYS: tuple[str, ...] = (
    "id",
    "ref",
    "claim_id",
    "channel_id",
    "finding_id",
    "work_order_id",
    "strategy_id",
    "hypothesis_id",
    "candidate_id",
)
#: Keys whose value *is* the vulnerability class, most specific first.
_CATEGORY_KEYS: tuple[str, ...] = (
    "category",
    "claim_class",
    "vulnerability_class",
    "class",
    "cwe",
    # Class-naming fields by construction: a producer that writes
    # ``type``/``candidate_type``/``vulnerability_type`` is naming the class, not
    # the surface.  Keeping them out of this list (or behind the vocabulary
    # guard) is what made r15's ``information_disclosure`` candidates register as
    # ``unclassified`` -- i.e. a real finding that can never be confirmed because
    # *my* word list did not contain the word.  The vocabulary is a floor for
    # surface-kind fields, never a gate on a declared class.
    "type",
    "candidate_type",
    "vulnerability_type",
)

#: Field names a *verdict* uses for the evidence it cites.  The first four are
#: the platform's own spelling; ``evidence`` is what the model actually writes
# (measured r19 2026-09-16: 88 of 106 verdict rows carried ``evidence`` and the
#: platform read none of them, so every channel stayed ``needs_evidence`` with an
#: empty ref list and nothing could ever be accepted).  A value may be a list or
#: a comma/semicolon/whitespace separated string -- the model does both.
VERDICT_EVIDENCE_KEYS: tuple[str, ...] = (
    "evidence_ref",
    "evidence_refs",
    "evidence_ref_ids",
    "before_after_evidence_ref",
    "evidence",
)

#: Field names a *verdict* uses for the class it judged.  ``class``/``family``
#: are the model's spelling; ``family`` is only taken when it really names a
#: class (the same guard the registration path uses).
VERDICT_CLASS_KEYS: tuple[str, ...] = ("category", "vulnerability_class", "class")
VERDICT_SURFACE_KEYS: tuple[str, ...] = ("family", "channel_type")


def _split_ref_tokens(value: Any) -> tuple[str, ...]:
    """Evidence ids out of one field, however the producer packed them.

    r19 wrote ``"toolenv_a, toolenv_b"`` in one row and ``["toolenv_a", ...]`` in
    the next.  Both are the same fact; only one spelling was readable.
    """

    if isinstance(value, (list, tuple, set, frozenset)):
        return tuple(
            token
            for entry in value
            for token in _split_ref_tokens(entry)
        )
    text = str(value or "").strip()
    if not text:
        return ()
    for separator in (";", ",", "\n", " ", "\t"):
        text = text.replace(separator, "\n")
    return tuple(token.strip() for token in text.split("\n") if token.strip())


def evidence_ref_tokens(value: Any) -> tuple[str, ...]:
    """Flatten evidence ids from strings, comma/space lists and nested lists."""

    return _split_ref_tokens(value)


def verdict_evidence_refs(item: Mapping[str, Any]) -> list[str]:
    """The evidence ids a verdict cites, in any of the spellings producers use."""

    refs: list[str] = []
    for key in VERDICT_EVIDENCE_KEYS:
        for token in _split_ref_tokens(item.get(key)):
            # A citation may be a platform ref that *wraps* the evidence id
            # ("web_access:<evidence_id>:<code>").  Resolving it to the id it
            # wraps is what lets the ledger/judge reach the artifact; the raw
            # token is kept after it so the citation stays auditable.
            wrapped = platform_ref_evidence_id(token)
            refs.append(wrapped or token)
            if wrapped and wrapped != token:
                refs.append(token)
    return list(dict.fromkeys(refs))


#: Platform-derived refs look like ``<scheme>:<evidence_id>:<detail...>``.  The
#: scheme is protocol vocabulary (existence / access), and only the middle token
#: is an evidence id.
_PLATFORM_REF_SCHEMES = (
    "ev",
    "web_access",
    "web_existence",
    "web_access_ref",
    "web_existence_ref",
)


def platform_ref_evidence_id(value: Any) -> str:
    """The evidence id a platform ref wraps, or ``""`` when it wraps none.

    r21 (2026-09-16): the judge cited ``web_access:ev_tool_…:curl_http_probe:200
    http://…`` -- a *derived* ref whose evidence id was the only part the ledger
    could resolve, while the platform's own derivation invented
    ``web_access:{event_id}:{tool}:{code}`` instead.  Resolving the wrapped id is
    structure only: it never reads a class or a target out of the name.
    """

    text = str(value or "").strip()
    if not text:
        return ""
    for scheme in _PLATFORM_REF_SCHEMES:
        prefix = scheme + ":"
        if not text.startswith(prefix):
            continue
        remainder = text[len(prefix):]
        token = remainder.split(":", 1)[0].split()[0].strip()
        if token.startswith(("ev_", "ev_tool_", "toolenv_", "evidence_")):
            return token
    return ""


def verdict_category(item: Mapping[str, Any]) -> str:
    """The class a verdict judged, from its own fields only.

    A verdict's own class wins over anything derived from its label, but a
    *surface* descriptor (``technology``, ``login_interface``) is not a class:
    the vocabulary is a floor for those, never a gate on a class-naming field
    (review 02 §1.1 / the r15 lesson).
    """

    for key in VERDICT_CLASS_KEYS:
        token = normalize_category(_first_text(item, (key,)))
        # ``"auth/login_form"`` names the class in its first segment (the rest is
        # the model's detail), the same rule ``split_channel_label`` applies to a
        # label: identity first, detail after.
        if "/" in token:
            token = token.split("/", 1)[0].strip()
        if token and token != UNCLASSIFIED:
            return token
    fallback = normalize_category(_first_text(item, VERDICT_SURFACE_KEYS))
    if is_vulnerability_class(fallback):
        return fallback
    return ""
#: ``channel_type``/``family`` are usually *surface* kinds ("query_param",
#: "form", "upload", "login-interface / auth"), so they only count as a class
#: when they actually name one.  Treating them blindly as the class put surface
#: words into ``claims_by_class`` and made the probe pass aim at the wrong class;
# ignoring them entirely left channels closable-never.  ``family``
#: is included because producers that skip ``category`` tend to carry the class
#: there -- the ``is_vulnerability_class`` guard keeps a surface description from
#: ever being promoted into a class.
#: ``channel_type``/``family`` are *surface* descriptors ("query_param", "form",
#: "login-interface / auth"), so they only count when the token really names a
#: class.  That guard belongs here, not on the class-naming fields above.
_CATEGORY_FALLBACK_KEYS: tuple[str, ...] = ("channel_type", "family")
_TARGET_KEYS: tuple[str, ...] = (
    "url",
    "target",
    "channel_url",
    "endpoint",
)


def normalize_category(value: Any) -> str:
    """Class vocabulary form (``SQL Injection`` -> ``sql_injection``)."""

    return normalize_class_token(value)


def _first_text(item: Mapping[str, Any], keys: Iterable[str]) -> str:
    for key in keys:
        value = item.get(key)
        text = str(value or "").strip()
        if text:
            return text
    return ""


def _text_list(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        text = value.strip()
        return (text,) if text else ()
    if isinstance(value, (list, tuple, set, frozenset)):
        return tuple(token for token in (ref_token(entry) for entry in value) if token)
    return ()


#: Fields a judgement row may use to name the channel/claim it is about.  These
#: are the producer's own names (the judge contract offers ``channel_id`` and
#: ``channel`` as an alias), so binding a refusal to a channel is structure, not a
#: guess.  ``level`` is deliberately absent: a level says *how deep* a claim was
#: judged, never *which* claim it was.
_JUDGE_CHANNEL_KEYS: tuple[str, ...] = (
    "channel_id",
    "claim_id",
    "channel",
    "channel_ref",
    "work_order_id",
    "finding_id",
)
#: ...and the fields that name the class, mirroring the judge contract.
_JUDGE_CLASS_KEYS: tuple[str, ...] = ("class", "category", "vulnerability_class", "vulnerability_type")


def judge_decision_channel_id(row: Mapping[str, Any]) -> str:
    """The channel a judgement row is about ("" when it names none)."""

    return _first_text(row, _JUDGE_CHANNEL_KEYS)


def judge_decision_class(row: Mapping[str, Any]) -> str:
    """The class a judgement row declared ("" when it declared none)."""

    return _first_text(row, _JUDGE_CLASS_KEYS)


def judge_decision_missing(row: Mapping[str, Any]) -> str:
    """What the judge said would make the answer acceptable, as one line."""

    for key in ("missing", "missing_evidence", "what_is_missing", "gaps"):
        value = row.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()[:400]
        if isinstance(value, (list, tuple, set, frozenset)):
            parts = [str(entry).strip() for entry in value if str(entry).strip()]
            if parts:
                return "; ".join(parts)[:400]
    return ""


def ref_token(value: Any) -> str:
    """The id a ref entry names (an inline-evidence suffix is not part of it).

    See :func:`split_ref_inline_evidence`.
    """

    token, _evidence = split_ref_inline_evidence(value)
    return token


#: A ref string may carry the evidence it rests on inline: ``id [ev_1, ev_2]``.
#: Splitting that out is *structure*, never name-guessing: the class still has to
#: be declared in ``class``/``category`` (design L17), and nothing here looks at
#: a ``kind:class:target`` segment.
_INLINE_EVIDENCE_RE = re.compile(r"\s*\[([^\]]*)\]\s*$")


def split_ref_inline_evidence(value: Any) -> tuple[str, tuple[str, ...]]:
    """``"l3c_x:http://h/a [ev_1, ev_2]"`` -> ``("l3c_x:http://h/a", ("ev_1", "ev_2"))``.

    r21 (2026-09-16) packed id, class and evidence into one ref string.  The id
    must not swallow the trailing evidence list: that inflated
    ``hash_claim_id`` to 103 hashed ids *and* hid real evidence from the ledger.
    """

    if isinstance(value, Mapping):
        return _ref_token_from_mapping(value), ()
    text = str(value or "").strip()
    if not text or text.lower() == "none":
        return "", ()
    match = _INLINE_EVIDENCE_RE.search(text)
    if not match:
        return text, ()
    evidence = tuple(token for token in _split_ref_tokens(match.group(1)) if token)
    return text[: match.start()].strip(), evidence


def _ref_token_from_mapping(value: Mapping[str, Any]) -> str:
    for key in _ID_KEYS:
        token = str(value.get(key) or "").strip()
        if token:
            return token
    return ""


def _declared_objects(body: Mapping[str, Any]) -> Iterable[Mapping[str, Any]]:
    metadata = body.get("metadata") if isinstance(body.get("metadata"), Mapping) else {}
    for container, key in _DECLARED_OBJECT_SOURCES:
        source = body if container == "body" else metadata
        for item in source.get(key) or ():
            if isinstance(item, Mapping):
                yield item
    # The execution envelope carries the attack channels Stage 1 handed off, three
    # levels deep in metadata.  Without this path the channel registry sees only
    # the bare ids and every ASM candidate reads "unclassified" with no target —
    # measured on eng_phase1d_clean_20261025: 22 channels, 22 without class, 12
    # with empty targets, while the envelope itself carried category="technology".
    envelope = metadata.get("agent_execution_envelope")
    if isinstance(envelope, Mapping):
        context_refs = envelope.get("context_refs")
        if isinstance(context_refs, Mapping):
            for item in context_refs.get("attack_channels") or ():
                if isinstance(item, Mapping):
                    yield item


#: Keys that point at the channel (Stage 1 finding / candidate) a declared
#: object belongs to.  A producer that invents its own work-order id still names
#: the channel it works on; merging the two under the channel's id is what lets
#: the facts (category, target) and the judge's verdict reach the registered
# channel.  Measured r14 (2026-09-16): 11 channels registered, 0 judged,
#: every one ``unclassified``, because ``work_order_id`` and ``finding_id``
#: never met.
_CHANNEL_REF_KEYS: tuple[str, ...] = (
    "channel_ref",
    "channel_finding_id",
    "finding_ref",
    "finding_id",
    "candidate_id",
)


def _id_aliases(objects: Iterable[Mapping[str, Any]]) -> dict[str, str]:
    """Map an invented id onto the id it references, when that id is known here.

    Only a reference that *matches an id present in this payload* counts, so a
    free-form ``channel: "auth-login-interface"`` label can never be promoted
    into an identity.
    """

    rows = [item for item in objects if isinstance(item, Mapping)]
    known = {_first_text(item, _ID_KEYS) for item in rows}
    known.discard("")
    aliases: dict[str, str] = {}
    for item in rows:
        own = _first_text(item, _ID_KEYS)
        if not own:
            continue
        for key in _CHANNEL_REF_KEYS:
            raw = item.get(key)
            for token in _text_list(raw) or _first_text(item, (key,)).replace(",", " ").split():
                token = token.strip()
                if token and token in known and token != own:
                    aliases[own] = token
                    break
            if own in aliases:
                break
    return aliases


def declared_claim_facts(body: Mapping[str, Any]) -> dict[str, dict[str, str]]:
    """Claim id -> the facts the producer declared about it.

    Later declarations win, so a producer that re-emits an object with a filled
    in category upgrades the earlier, thinner one.
    """

    facts: dict[str, dict[str, str]] = {}
    for item in _declared_objects(body):
        claim_id = _first_text(item, _ID_KEYS)
        if not claim_id:
            continue
        row = facts.setdefault(claim_id, {})
        category = normalize_category(_first_text(item, _CATEGORY_KEYS))
        if not category:
            fallback = normalize_category(_first_text(item, _CATEGORY_FALLBACK_KEYS))
            if is_vulnerability_class(fallback):
                category = fallback
        if category:
            row["category"] = category
        target = _first_text(item, _TARGET_KEYS)
        if target:
            row["target"] = target
        objective = str(
            item.get("objective")
            or item.get("channel_objective")
            or item.get("claim")
            or item.get("summary")
            or ""
        ).strip()
        if objective:
            row["claim"] = objective
        source_hypothesis_id = str(item.get("source_hypothesis_id") or "").strip()
        if source_hypothesis_id:
            row["source_hypothesis_id"] = source_hypothesis_id
    # A *verdict* declares facts too: it names the channel and the class it
    # judged.  Without this the projection never learned a class the model only
    # ever stated in ``channel_verdicts`` (r19: 32 channels, 27 without a class,
    # while the verdicts carried ``class: "auth/login_form"`` / ``"technology"``).
    # Declared objects still win -- they are the registration's own words.
    metadata = body.get("metadata") if isinstance(body.get("metadata"), Mapping) else {}
    for container in (body, metadata):
        for item in container.get("channel_verdicts") or ():
            if not isinstance(item, Mapping):
                continue
            claim_id, label_category = split_channel_label(
                _first_text(
                    item,
                    ("channel", "channel_id", "channel_finding_id", "finding_id"),
                )
            )
            if not claim_id:
                continue
            row = facts.setdefault(claim_id, {})
            category = verdict_category(item) or label_category
            if category and category != UNCLASSIFIED:
                row.setdefault("category", category)
            target = _first_text(item, ("url", "target"))
            if target:
                row.setdefault("target", target)
    # A ref *string* may carry its evidence inline ("id:target [ev_1, ev_2]").
    # Keep those ids as declared evidence for that claim so the bracket suffix is
    # not thrown away with the id (r21: the whole string was the channel id).
    for key in (
        *CHANNEL_REF_KEYS,
        "l3_candidate_refs",
        "candidate_finding_refs",
        "poc_strategy_refs",
        "command_primitive_refs",
        "l4_control_refs",
        "l5_impact_refs",
    ):
        for entry in body.get(key) or ():
            if isinstance(entry, Mapping):
                continue
            claim_id, inline_evidence = split_ref_inline_evidence(entry)
            if not claim_id or not inline_evidence:
                continue
            row = facts.setdefault(claim_id, {})
            existing = [
                token
                for token in str(row.get("evidence_refs") or "").split(",")
                if token
            ]
            row["evidence_refs"] = ",".join(
                dict.fromkeys([*existing, *inline_evidence])
            )
    # One identity per channel: a work order that names the finding it works on
    # is merged under that finding's id, so the category the finding carried and
    # the verdict the judge later writes land on the same claim.
    # A Host hypothesis and the Judge obligation materialized from it are one
    # channel. New producers carry the relation explicitly; historical target
    # states used the platform's stable obligation identity.
    for canonical, row in list(facts.items()):
        linked_hypothesis_id = str(row.get("source_hypothesis_id") or "").strip()
        if not linked_hypothesis_id and canonical.startswith(
            "obligation:hypothesis:"
        ):
            linked_hypothesis_id = canonical.removeprefix(
                "obligation:hypothesis:"
            )
        hypothesis_row = facts.get(linked_hypothesis_id)
        if not hypothesis_row or linked_hypothesis_id == canonical:
            continue
        for key, value in hypothesis_row.items():
            row.setdefault(key, value)
        del facts[linked_hypothesis_id]

    aliases = _id_aliases(_declared_objects(body))
    for alias, canonical in aliases.items():
        if alias not in facts:
            continue
        merged = facts.setdefault(canonical, {})
        for key, value in facts[alias].items():
            merged.setdefault(key, value)
        del facts[alias]
    return facts


def registered_claim_ids(body: Mapping[str, Any]) -> dict[str, str]:
    """Every claim this payload opened, mapped to how it was declared.

    The value is ``"declared_object"`` when the payload carries the object that
    declares the facts, and ``"ref"`` when only the id was referenced.  The
    distinction is what lets the coverage reading tell "opened with a category"
    apart from "opened with nothing but an id".

    A channel is a target point × a vulnerability class.  An id that carries
    neither -- a bare type word (``candidate``), a proof reference
    (``command_primitive:...``), an obligation id (``obligation:...``) -- is not
    a channel, and opening it as one is what made r30 read 35 channels when only
    8 carried a target and a class.  The registration filters by this structural
    property, not by guessing an id prefix: a ref only opens a channel when it
    resolves to a declared object that names a target or a category.
    """

    declared = declared_claim_facts(body)
    # A reference written under an invented id resolves to the canonical claim,
    # so one channel cannot appear twice under two id spaces.
    aliases = _id_aliases(_declared_objects(body))
    out: dict[str, str] = {}

    def _is_channel(facts: Mapping[str, Any]) -> bool:
        return bool(
            str(facts.get("target") or "").strip()
            or normalize_category(facts.get("category"))
        )

    for key in REGISTERED_REF_KEYS:
        for ref in _text_list(body.get(key)):
            # An obligation id names work the ledger already tracks; it is not a
            # channel.  Measured on eng_phase1d_clean_20261025: the model wrote
            # obligation:web:endpoint:... into work_order_refs, which opened
            # channels with no target and no class.
            if ref.startswith("obligation:"):
                continue
            canonical = aliases.get(ref, ref)
            if canonical in declared:
                if _is_channel(declared[canonical]):
                    out.setdefault(canonical, "declared_object")
            else:
                # A bare ref with no declared facts in this payload still opens a
                # channel when it is a known finding/work-order id pattern that
                # a later payload will declare.  Without any structural signal
                # at all it is not a channel: it is an id somebody put in the
                # wrong list.
                pass
    for claim_id in declared:
        if _is_channel(declared[claim_id]):
            out.setdefault(claim_id, "declared_object")
    return out


def channel_registrations(body: Mapping[str, Any]) -> tuple[dict[str, str], ...]:
    """One row per opened claim: ``claim_id`` plus its declared facts.

    Ids are returned in a stable order (sorted) so the ledger is a pure function
    of the payload and two identical payloads cannot produce two orderings.
    """

    facts = declared_claim_facts(body)
    rows: list[dict[str, str]] = []
    for claim_id, source in sorted(registered_claim_ids(body).items()):
        declared = facts.get(claim_id) or {}
        rows.append(
            {
                "claim_id": claim_id,
                "category": normalize_category(declared.get("category")) or UNCLASSIFIED,
                "target": str(declared.get("target") or ""),
                "claim": str(declared.get("claim") or ""),
                "source": source,
            }
        )
    return tuple(rows)


def _downgrade_actions(body: Mapping[str, Any]) -> Iterable[Mapping[str, Any]]:
    """Downgrade repair actions, as structured rows.

    The action is a string (``downgrade_to_evidence_only:<channel-id>:reason=…``)
    because that is what the runtime records; parsing it here keeps the parsing
    in one place and out of ``workspace_state``.
    """

    raw = body.get("repair_actions")
    if isinstance(raw, str):
        raw = (raw,)
    for action in raw or ():
        text = str(action or "").strip()
        lowered = text.lower()
        if not (
            lowered.startswith("downgrade_to_evidence_only:")
            or lowered.startswith("skip_l4_control:")
            or lowered.startswith("skip_l5_impact:")
        ):
            continue
        rest = text.split(":", 1)[1] if ":" in text else ""
        claim_id = rest.split(":", 1)[0].strip() if rest else ""
        if not claim_id:
            continue
        reason = rest.split(":reason=", 1)[1].strip() if ":reason=" in rest else ""
        yield {"claim_id": claim_id, "verdict": "downgraded", "reason": reason}


#: Verdict producers often write the channel as a pipe-joined label
# ("<id>|<category>|<type>|GET /path") instead of a bare id.  r17s
#: (2026-09-16): 34 verdicts carried that shape, **none** matched a registered
#: channel, so ``judged`` stayed 0 while the model had in fact confirmed a
#: channel with a real evidence_ref.  The identity is the first segment; the rest
#: are facts about it.
_CHANNEL_LABEL_SEPARATOR = "|"


def split_channel_label(value: Any) -> tuple[str, str]:
    """``"<id>|<category>|…"`` -> ``(id, declared_category)``.

    A bare id is returned unchanged so the same reader works for producers that
    write one.
    """

    text = str(value or "").strip()
    if _CHANNEL_LABEL_SEPARATOR not in text:
        return text, ""
    parts = [part.strip() for part in text.split(_CHANNEL_LABEL_SEPARATOR)]
    claim_id = parts[0] if parts else ""
    category = normalize_category(parts[1]) if len(parts) > 1 else ""
    return claim_id, category


def declared_verdicts(body: Mapping[str, Any]) -> tuple[dict[str, Any], ...]:
    """Claims whose state this payload already declares, short of acceptance.

    Three producers, one rule: record what was declared, never more.

    * ``channel_verdicts`` -- a rich entry cites the channel it is about.  A
      refuted entry with a bounded probe is ``refuted``; ``unresolved`` is
      ``inconclusive`` (tried, not reproduced); ``confirmed`` is
      ``needs_evidence`` because a model's confirmation is an input, not a
      platform verdict.
    * a proof ref or a proof object bound to a channel -- ``needs_evidence``
      with the evidence it cites, or with ``missing=target_bound_ref`` when it
      cites none.
    * a downgrade repair action -- ``needs_evidence``: the channel was closed at
      a downgraded level, which is not the same as an accepted finding.
    """

    declared = declared_claim_facts(body)
    metadata = body.get("metadata") if isinstance(body.get("metadata"), Mapping) else {}
    rows: dict[str, dict[str, Any]] = {}

    def row(claim_id: str) -> dict[str, Any] | None:
        claim_id = str(claim_id or "").strip()
        if not claim_id:
            return None
        facts = declared.get(claim_id) or {}
        return rows.setdefault(
            claim_id,
            {
                "claim_id": claim_id,
                "category": normalize_category(facts.get("category")) or UNCLASSIFIED,
                "target": str(facts.get("target") or ""),
                "claim": str(facts.get("claim") or ""),
                "status": DECLARED_NEEDS_EVIDENCE,
                "missing": [],
                "evidence_refs": [],
                "reason": "",
            },
        )

    def evidence(item: Mapping[str, Any]) -> list[str]:
        # One reader for every producer spelling (r19: the model's ``evidence``
        # rows were invisible here, so 106 verdicts became 0 usable refs).
        return verdict_evidence_refs(item)

    for source in (body.get("channel_verdicts"), metadata.get("channel_verdicts")):
        for item in source or ():
            if not isinstance(item, Mapping):
                continue
            verdict = str(item.get("verdict") or item.get("status") or "").strip().lower()
            raw_label = _first_text(
                item, ("channel_finding_id", "channel_id", "channel", "finding_id")
            )
            claim_ref, label_category = split_channel_label(raw_label)
            entry = row(claim_ref)
            if entry is None:
                continue
            own_category = verdict_category(item)
            if own_category:
                # The verdict judged *this* class ("class": "auth/login_form",
                # "family": "xss"): that is a declared class, not a guess from a
                # name, so it outranks the registration's ``unclassified``.
                entry["category"] = own_category
            elif label_category and entry["category"] == UNCLASSIFIED:
                # The label carried a class the facts did not ("<id>|login-interface").
                entry["category"] = label_category
            if raw_label and raw_label != claim_ref:
                entry["label"] = raw_label[:200]
            refs = evidence(item)
            entry["evidence_refs"] = list(dict.fromkeys([*entry["evidence_refs"], *refs]))
            entry["reason"] = str(item.get("reason") or entry["reason"])
            alternatives = _text_list(item.get("attempted_alternatives"))
            repairs = _text_list(item.get("repair_actions"))
            if verdict == "refuted" and refs and alternatives:
                entry["status"] = DECLARED_REFUTED
                entry["missing"] = []
            elif verdict == "unresolved" and repairs:
                entry["status"] = DECLARED_INCONCLUSIVE
                entry["missing"] = ["counterexample"]
            else:
                entry["status"] = DECLARED_NEEDS_EVIDENCE

    for key in PROOF_REF_KEYS:
        for ref in _text_list(body.get(key)):
            entry = row(ref)
            if entry is not None:
                entry["missing"] = ["target_bound_ref"]

    for name in PROOF_OBJECT_KEYS:
        for item in body.get(name) or ():
            if not isinstance(item, Mapping):
                continue
            for binding in PROOF_CHANNEL_BINDING_KEYS:
                entry = row(item.get(binding))
                if entry is None:
                    continue
                refs = evidence(item)
                entry["evidence_refs"] = list(dict.fromkeys([*entry["evidence_refs"], *refs]))
                if not refs and "target_bound_ref" not in entry["missing"]:
                    entry["missing"] = [*entry["missing"], "target_bound_ref"]

    for action in _downgrade_actions(body):
        entry = row(action["claim_id"])
        if entry is None:
            continue
        entry["reason"] = str(action.get("reason") or entry["reason"])
        if "target_bound_ref" not in entry["missing"]:
            entry["missing"] = [*entry["missing"], "target_bound_ref"]

    for entry in rows.values():
        if entry["status"] == DECLARED_NEEDS_EVIDENCE:
            entry["missing"] = list(
                dict.fromkeys([*entry["missing"], "platform_judgement"])
            )
    return tuple(rows[claim_id] for claim_id in sorted(rows))
