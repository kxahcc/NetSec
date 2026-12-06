"""Typed, effect-first proof planning for Host evidence opportunities.

Evidence readiness and claim readiness are deliberately separate. A strong
observation can be worth retaining and investigating without satisfying the
evidence contract for a vulnerability claim. This module turns the existing
proof-lane archetypes into an actionable plan while keeping security reasoning
model-owned: it reports missing evidence and candidate capabilities, but never
creates a finding or chooses a verdict.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import urlparse

from netsec_v2_contracts.class_names import canonical_class_name

from .host_coverage_contract import proof_lane_contract
from .host_domain_contract import effect_kind_for_claim


PROOF_PLAN_SCHEMA_VERSION = "netsec.host_proof_plan/1"
CLAIM_PROJECTION_SCHEMA_VERSION = "netsec.host_claim_projection/1"


def _strings(value: Any) -> tuple[str, ...]:
    if value in (None, "", (), [], {}):
        return ()
    if isinstance(value, str):
        values: Iterable[Any] = (value,)
    elif isinstance(value, Iterable) and not isinstance(value, Mapping):
        values = value
    else:
        return ()
    return tuple(
        dict.fromkeys(
            str(item).strip()
            for item in values
            if str(item).strip()
        )
    )


def _kind_key(value: Any) -> str:
    return (
        str(value or "")
        .strip()
        .casefold()
        .replace(" ", "-")
        .replace("_", "-")
    )


def _capability_card(
    *,
    class_name: str,
    effect_kind: str,
    required: tuple[str, ...],
    one_of: tuple[str, ...],
    contract: Mapping[str, Any],
    evidence_shape: str,
) -> dict[str, Any]:
    """Describe the capability needed for an evidence gap, not a fixed workflow."""

    required_keys = {_kind_key(item) for item in required}
    one_of_keys = {_kind_key(item) for item in one_of}
    preconditions = [
        "authorized_scope",
        "target_bound_request_or_execution",
    ]
    if one_of_keys.intersection(
        {
            "http-differential",
            "parser-differential",
            "redirect-observation",
            "race-observation",
        }
    ):
        preconditions.append("stable_control_and_minimal_perturbation")
    if (
        "browser-execution" in required_keys
        or "browser-execution" in one_of_keys
    ):
        preconditions.append("browser_session_at_exact_target_sink")
    if one_of_keys.intersection(
        {
            "credential-accepted",
            "authenticated-session",
            "session-fixation-signal",
            "cross-identity-access",
            "unauthorized-resource-access",
        }
    ):
        preconditions.append("usable_authentication_or_identity_context")
    cleanup_requirements: list[str] = []
    if bool(contract.get("verified_change_readback_rollback_required")):
        cleanup_requirements.append(
            "verified_rollback_and_identical_post_rollback_readback"
        )
    if class_name == "file_upload":
        cleanup_requirements.append("remove_uploaded_artifact_and_verify_absence")
    risk_boundary = (
        "state_changing_with_cleanup"
        if cleanup_requirements
        else "bounded_observation_or_execution"
    )
    capability_key = "capability-" + hashlib.sha256(
        json.dumps(
            {
                "class": class_name,
                "effect": effect_kind,
                "required": list(required),
                "one_of": list(one_of),
            },
            ensure_ascii=False,
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()[:16]
    return {
        "capability_id": capability_key,
        "evidence_gap": evidence_shape,
        "required_evidence_kinds": list(required),
        "one_of_evidence_kinds": list(one_of),
        "candidate_tool_refs": list(_strings(contract.get("candidate_tools"))),
        "methodology_skill_refs": list(
            _strings(contract.get("methodology_skill_refs"))
        ),
        "preconditions": list(dict.fromkeys(preconditions)),
        "cleanup_requirements": cleanup_requirements,
        "risk_boundary": risk_boundary,
        "generic_http_fallback_only": bool(
            contract.get("generic_http_is_fallback_only")
        ),
    }


def _required_sequence(
    row: Mapping[str, Any],
    claim_class: str,
) -> list[dict[str, Any]]:
    """Return a tool-neutral proof sequence for transaction-shaped mechanisms."""

    name = str(row.get("parameter") or row.get("name") or "").strip().casefold()
    path = urlparse(str(row.get("target") or row.get("endpoint") or "")).path.casefold()
    if claim_class == "csrf":
        return [
            {
                "step": "baseline_readback",
                "evidence": "read the pre-change state with a non-mutating control request",
            },
            {
                "step": "ambient_cross_site_context",
                "evidence": "deliver the state-changing request from a different origin using the victim's ambient authenticated session",
            },
            {"step": "tokenless_change", "evidence": "mutation request omits the anti-CSRF token"},
            {
                "step": "post_change_readback",
                "evidence": "use the changed value or state to read back the effect, not the pre-change oracle",
            },
            {
                "step": "rollback",
                "evidence": "restore the same state object and value that baseline observed",
            },
            {
                "step": "post_rollback_readback",
                "evidence": "repeat the exact baseline read request; only its expected assertion may differ",
            },
        ]
    if claim_class == "path_traversal":
        return [
            {"step": "control_selector", "evidence": "an intended resource is read as control"},
            {"step": "traversal_selector", "evidence": "a boundary-crossing selector is requested"},
            {"step": "file_readback", "evidence": "target-bound file/content bytes prove the selected resource"},
            {"step": "cleanup_if_written", "evidence": "any write effect is removed and verified absent"},
        ]
    if claim_class == "brute_force":
        return [
            {
                "step": "credential_control",
                "evidence": "one independently accepted credential establishes the success oracle",
            },
            {
                "step": "bounded_invalid_attempts",
                "evidence": "use an observed form/query field and at least four repeatable invalid credentials",
            },
            {
                "step": "throttle_or_lockout_check",
                "evidence": "measure rate limiting, delay, lockout, or their absence across the bounded sequence",
            },
            {
                "step": "bounded_success_check",
                "evidence": "success and failure remain distinguishable and the account is left usable",
            },
        ]
    if claim_class == "weak_session":
        return [
            {"step": "cookie_scope_readback", "evidence": "the session cookie is observed at the target origin with its exact flags"},
            {"step": "script_or_replay_effect", "evidence": "either page JavaScript reads the cookie or an independent client reproduces the session"},
            {"step": "impact_boundary", "evidence": "the claim states only the demonstrated readability or replay effect"},
        ]
    if claim_class == "xss":
        method = str(row.get("method") or "GET").strip().upper()
        evidence_kinds = {
            _kind_key(item)
            for item in (
                _strings(row.get("fact_kinds"))
                + _strings(row.get("observed_evidence_kinds"))
            )
        }
        storage_required = bool(
            row.get("storage_required")
            or row.get("persistence_required")
            or evidence_kinds.intersection(
                {
                    "state-change-readback",
                    "upload-readback",
                    "stored-payload",
                    "persistence-readback",
                }
            )
        )
        if storage_required:
            return [
                {
                    "step": "baseline_state_control",
                    "evidence": "record the pre-write state or a non-payload control response",
                },
                {
                    "step": "stored_payload_write",
                    "evidence": "write a unique benign marker through the observed state-changing sink",
                },
                {
                    "step": "browser_execution_at_sink",
                    "evidence": "the target page emits a dialog, console event or payload-bound DOM assertion",
                },
                {
                    "step": "cleanup_or_restore",
                    "evidence": "remove the stored value through an application or proven privileged cleanup path",
                },
                {
                    "step": "post_cleanup_absence",
                    "evidence": "an independent readback proves the marker and state are no longer present",
                },
            ]
        if method in {"POST", "PUT", "PATCH", "DELETE"}:
            return [
                {
                    "step": "control_observation",
                    "evidence": "record a benign control request through the observed method",
                },
                {
                    "step": "payload_request_response",
                    "evidence": "the marker-bearing request reaches the server-side rendering path",
                },
                {
                    "step": "independent_readback_if_state_changed",
                    "evidence": "if the request persisted state, a separate GET must return the marker",
                },
                {
                    "step": "browser_execution_at_sink",
                    "evidence": "Chromium records target-triggered execution bound to the exact marker",
                },
                {
                    "step": "cleanup_if_persisted",
                    "evidence": "only a durable write requires removal and restoration proof",
                },
                {
                    "step": "post_cleanup_absence_if_persisted",
                    "evidence": "if written, an independent readback proves marker and state are absent",
                },
            ]
        return [
            {
                "step": "control_observation",
                "evidence": "a benign control value follows the same rendering path",
            },
            {
                "step": "payload_response",
                "evidence": "the exact marker-bearing payload is reflected or reaches the client-side source",
            },
            {
                "step": "browser_execution_at_sink",
                "evidence": "Chromium records target-triggered execution bound to the exact payload marker",
            },
        ]
    if claim_class == "info_disclosure" and re.search(r"index of|listing|source|config", str(row).casefold()):
        return [
            {"step": "anonymous_or_control_request", "evidence": "the resource is requested with a control context"},
            {"step": "content_bound_readback", "evidence": "returned bytes prove the disclosed resource itself"},
        ]
    if name and path:
        return [
            {"step": "control_observation", "evidence": "stable baseline for the claimed subject"},
            {"step": "minimal_perturbation", "evidence": "one variable is changed"},
            {"step": "independent_effect_readback", "evidence": "the effect is bound back to the same target"},
        ]
    return []


def browser_action_template(parameter: str) -> dict[str, Any]:
    """Return the tool-neutral Chromium action contract for one form field."""

    return {
        "parameter_selector": f'[name="{parameter}"]',
        "submit_selector": (
            "form input[type='submit'], form button[type='submit'], "
            "form button:has-text('Include'), form button:has-text('Submit'), "
            "form button"
        ),
        "required_action_kinds": ["fill", "click", "expect"],
        "instruction": (
            "Submit the observed form in Chromium with the model-chosen "
            "marker payload, then submit an explicit expect action whose script "
            "names the same quoted marker and proves target-triggered execution. "
            "A GET navigation containing the parameter does not exercise a POST "
            "sink. Preserve parser and attribute separators when the sink decodes "
            "URL text; decodeURI preserves percent-encoded reserved separators, so "
            "encoding guidance must be checked against the target's actual parser."
        ),
    }


def _normalize_ref_kinds(value: Any) -> dict[str, list[str]]:
    rows = value if isinstance(value, Mapping) else {}
    normalized: dict[str, list[str]] = {}
    for reference, kinds in rows.items():
        ref = str(reference or "").strip()
        if not ref:
            continue
        normalized[ref] = list(_strings(kinds))
    return normalized


def _claim_ready_evidence_refs(
    plan: Mapping[str, Any],
    ref_kinds: Mapping[str, list[str]],
    atom_groups: Iterable[Mapping[str, Any]] = (),
    ref_auth_modes: Mapping[str, Iterable[Any]] | None = None,
) -> list[str]:
    """Pick refs that jointly satisfy the plan without borrowing uncited facts."""

    groups = [
        {
            "kind": str(group.get("kind") or "").strip(),
            "evidence_refs": list(_strings(group.get("evidence_refs"))),
        }
        for group in atom_groups
        if isinstance(group, Mapping) and _strings(group.get("evidence_refs"))
    ]
    if not ref_kinds and not groups:
        return []
    required = _strings(plan.get("required_evidence_kinds"))
    one_of = _strings(plan.get("one_of_evidence_kinds"))
    preferred_auth_modes = {
        str(item).strip().lower()
        for item in _strings(plan.get("preferred_auth_modes"))
        if str(item).strip()
    }

    def auth_preferred(references: Iterable[Any]) -> bool:
        if not preferred_auth_modes:
            return False
        return any(
            set(_strings((ref_auth_modes or {}).get(str(reference))))
            .intersection(preferred_auth_modes)
            for reference in references
        )

    def group_auth_preferred(group: Mapping[str, Any]) -> bool:
        return bool(
            set(_strings(group.get("auth_modes"))).intersection(preferred_auth_modes)
        )

    chosen: list[str] = []
    for required_kind in required:
        matching_groups = [
            group
            for group in groups
            if _kind_key(group["kind"]) == _kind_key(required_kind)
        ]
        preferred_groups = [
            group for group in matching_groups if group_auth_preferred(group)
        ]
        matching_groups = preferred_groups or matching_groups
        if matching_groups:
            chosen.extend(matching_groups[0]["evidence_refs"])
            continue
        matches = [
            reference
            for reference, kinds in ref_kinds.items()
            if _kind_key(required_kind) in {_kind_key(kind) for kind in kinds}
        ]
        match = next(
            (reference for reference in matches if auth_preferred((reference,))),
            matches[0] if matches else "",
        )
        if not match:
            return []
        chosen.append(match)
    if one_of:
        wanted = {_kind_key(kind) for kind in one_of}
        matching_groups = [
            group
            for group in groups
            if _kind_key(group["kind"]) in wanted
        ]
        preferred_groups = [
            group for group in matching_groups if group_auth_preferred(group)
        ]
        matching_groups = preferred_groups or matching_groups
        if matching_groups:
            chosen.extend(matching_groups[0]["evidence_refs"])
            return sorted(dict.fromkeys(chosen))
        matches = [
            reference
            for reference, kinds in ref_kinds.items()
            if wanted.intersection({_kind_key(kind) for kind in kinds})
        ]
        match = next(
            (reference for reference in matches if auth_preferred((reference,))),
            matches[0] if matches else "",
        )
        if not match:
            return []
        chosen.append(match)
    return sorted(dict.fromkeys(chosen))


def _evidence_records_by_reference(
    evidence_index: Mapping[str, Any],
) -> dict[str, Mapping[str, Any]]:
    records: dict[str, Mapping[str, Any]] = {}
    for evidence_id, raw in evidence_index.items():
        if not isinstance(raw, Mapping):
            continue
        record_id = str(raw.get("evidence_id") or evidence_id or "").strip()
        if not record_id:
            continue
        records[record_id] = raw
        if ":" in record_id:
            suffix = record_id.rsplit(":", 1)[-1]
            if len(suffix) >= 8:
                records.setdefault(suffix, raw)
    return records


def _claim_projection(
    *,
    row: Mapping[str, Any],
    plan: Mapping[str, Any],
    ready_refs: Iterable[Any],
    evidence_index: Mapping[str, Any],
) -> dict[str, Any]:
    refs = list(dict.fromkeys(str(item) for item in ready_refs if str(item)))
    records = _evidence_records_by_reference(evidence_index)
    artifact_requirements: list[dict[str, Any]] = []
    unread: list[str] = []
    missing: list[str] = []
    for reference in refs:
        record = records.get(reference)
        if record is None:
            missing.append(reference)
            continue
        evidence_id = str(record.get("evidence_id") or reference).strip()
        artifact_uri = str(record.get("artifact_uri") or "").strip()
        read = bool(record.get("agent_read"))
        artifact_requirements.append(
            {
                "evidence_ref": evidence_id,
                "artifact_uri": artifact_uri,
                "agent_read": read,
            }
        )
        if not read:
            unread.append(evidence_id)
    can_submit = bool(refs) and not unread and not missing
    return {
        "schema_version": CLAIM_PROJECTION_SCHEMA_VERSION,
        "plan_id": str(plan.get("plan_id") or ""),
        "claim_class": str(plan.get("claim_class") or ""),
        "effect_kind": str(plan.get("effect_kind") or ""),
        "target": str(row.get("target") or row.get("endpoint") or ""),
        "method": str(row.get("method") or "GET").strip().upper(),
        "parameter": str(row.get("parameter") or row.get("name") or ""),
        "evidence_refs": refs,
        "artifact_requirements": artifact_requirements,
        "unread_evidence_refs": unread,
        "missing_evidence_refs": missing,
        "can_submit_claim": can_submit,
        "next_action": (
            "submit_evidence_backed_claim"
            if can_submit
            else "read_claim_evidence_artifact"
            if unread
            else "resolve_claim_evidence_identity"
            if missing
            else "complete_evidence_atom_group"
        ),
    }


def build_proof_plan(
    *,
    claim_class: Any,
    effect_kind: Any = "",
    observed_evidence_kinds: Iterable[Any] = (),
    required_evidence_kinds: Iterable[Any] = (),
    one_of_evidence_kinds: Iterable[Any] = (),
    evidence_shape: str = "",
) -> dict[str, Any]:
    """Return one actionable proof plan for a model-selected mechanism.

    A plan is claim-ready only when every mandatory evidence kind is present and
    at least one member of the declared alternative group is present. Unknown
    mechanisms are not rejected: if the model declares explicit evidence kinds,
    those become authoritative through ``proof_lane_contract``.
    """

    class_name = canonical_class_name(claim_class)
    if not class_name:
        return {
            "schema_version": PROOF_PLAN_SCHEMA_VERSION,
            "claim_class": "",
            "effect_kind": "",
            "contract_origin": "unresolved",
            "evidence_shape": "",
            "observed_evidence_kinds": [],
            "required_evidence_kinds": [],
            "one_of_evidence_kinds": [],
            "satisfied_evidence_kinds": [],
            "missing_evidence": [],
            "candidate_tools": [],
            "methodology_skill_refs": [],
            "capability_card": {
                "capability_id": "",
                "evidence_gap": "declare a falsifiable mechanism and evidence contract",
                "candidate_tool_refs": [],
                "methodology_skill_refs": [],
                "preconditions": ["authorized_scope"],
                "cleanup_requirements": [],
                "risk_boundary": "unknown_until_mechanism_is_declared",
            },
            "claim_ready": False,
            "next_action": "declare_falsifiable_mechanism",
        }

    explicit_effect = str(effect_kind or "").strip().lower()
    selected_effect = explicit_effect or str(
        effect_kind_for_claim({"claim_class": class_name}) or ""
    ).strip().lower()
    contract = proof_lane_contract(
        class_name,
        effect_kind=selected_effect,
        required_evidence_kinds=required_evidence_kinds,
        one_of_evidence_kinds=one_of_evidence_kinds,
        evidence_shape=evidence_shape,
    )
    observed = {
        _kind_key(item)
        for item in _strings(observed_evidence_kinds)
        if _kind_key(item)
    }
    required = tuple(_strings(contract.get("required_evidence_kinds")))
    one_of = tuple(_strings(contract.get("one_of_evidence_kinds")))
    required_keys = {_kind_key(item) for item in required}
    one_of_keys = {_kind_key(item) for item in one_of}
    missing_required = tuple(
        item for item in required if _kind_key(item) not in observed
    )
    missing_one_of: tuple[str, ...] = ()
    if one_of and not observed.intersection(one_of_keys):
        missing_one_of = one_of
    missing = tuple(dict.fromkeys((*missing_required, *missing_one_of)))
    relevant_kinds = required_keys | one_of_keys
    satisfied = tuple(
        item
        for item in _strings(observed_evidence_kinds)
        if _kind_key(item) in relevant_kinds
    )
    contract_origin = str(contract.get("contract_origin") or "unresolved")
    unresolved_contract = contract_origin == "unresolved" and not (
        required or one_of
    )
    if unresolved_contract:
        missing = tuple(dict.fromkeys((*missing, "model_declared_proof_contract")))
    claim_ready = not missing
    if claim_ready:
        next_action = "submit_evidence_backed_claim"
    elif unresolved_contract:
        next_action = "declare_proof_contract"
    elif missing_one_of and not missing_required:
        next_action = "collect_one_of_required_effect_evidence"
    else:
        next_action = "collect_missing_proof_evidence"
    material = {
        "claim_class": class_name,
        "effect_kind": str(contract.get("effect_kind") or selected_effect),
        "required": list(required),
        "one_of": list(one_of),
        "observed": sorted(observed),
    }
    fingerprint = hashlib.sha256(
        json.dumps(material, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()[:16]
    effect_name = str(contract.get("effect_kind") or selected_effect)
    evidence_shape_value = str(contract.get("evidence_shape") or "")
    return {
        "schema_version": PROOF_PLAN_SCHEMA_VERSION,
        "plan_id": f"proof-plan-{fingerprint}",
        "claim_class": class_name,
        "effect_kind": effect_name,
        "contract_origin": contract_origin,
        "evidence_shape": evidence_shape_value,
        "observed_evidence_kinds": list(_strings(observed_evidence_kinds)),
        "required_evidence_kinds": list(required),
        "one_of_evidence_kinds": list(one_of),
        "satisfied_evidence_kinds": list(satisfied),
        "missing_evidence": list(missing),
        "candidate_tools": list(_strings(contract.get("candidate_tools"))),
        "methodology_skill_refs": list(
            _strings(contract.get("methodology_skill_refs"))
        ),
        "capability_card": _capability_card(
            class_name=class_name,
            effect_kind=effect_name,
            required=required,
            one_of=one_of,
            contract=contract,
            evidence_shape=evidence_shape_value,
        ),
        "claim_ready": claim_ready,
        "next_action": next_action,
    }


def enrich_opportunity_with_proof_plan(
    row: Mapping[str, Any],
    *,
    evidence_facts: Iterable[Mapping[str, Any]] = (),
    evidence_index: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Attach plans for all model-visible class suggestions on an opportunity."""

    enriched = dict(row)
    observed = _strings(row.get("fact_kinds"))
    ref_kinds = _normalize_ref_kinds(row.get("evidence_ref_fact_kinds"))
    atom_groups = [
        dict(group)
        for group in row.get("evidence_atom_groups") or ()
        if isinstance(group, Mapping)
    ]
    row_refs = set(_strings(row.get("evidence_refs")))
    for fact in evidence_facts:
        if not isinstance(fact, Mapping):
            continue
        kind = str(fact.get("kind") or "").strip()
        if not kind:
            continue
        for reference in _strings(fact.get("evidence_refs")):
            if reference in row_refs:
                ref_kinds.setdefault(reference, []).append(kind)
    ref_kinds = {
        reference: list(dict.fromkeys(kinds))
        for reference, kinds in ref_kinds.items()
    }
    plans = [
        build_proof_plan(
            claim_class=claim_class,
            observed_evidence_kinds=observed,
        )
        for claim_class in _strings(row.get("suggested_claim_classes"))
        if canonical_class_name(claim_class)
    ]
    for plan in plans:
        sequence = _required_sequence(row, str(plan.get("claim_class") or ""))
        if sequence:
            plan["required_sequence"] = sequence
            if plan.get("missing_evidence"):
                plan["next_action"] = "execute_required_sequence"
        if (
            str(plan.get("claim_class") or "").strip().lower() == "xss"
            and str(row.get("method") or "").strip().upper()
            in {"POST", "PUT", "PATCH"}
            and str(row.get("parameter") or row.get("name") or "").strip()
        ):
            parameter = str(row.get("parameter") or row.get("name") or "").strip()
            plan["browser_action_template"] = browser_action_template(parameter)
        if (
            str(plan.get("claim_class") or "").strip().lower()
            == "info_disclosure"
            and {
                str(item).strip().lower()
                for item in _strings(row.get("fact_kinds"))
            }.intersection({"setup-surface-exposure", "directory-listing"})
        ):
            plan["preferred_auth_modes"] = [
                "anonymous",
                "unauthenticated",
                "no_auth",
                "none",
            ]
    for plan in plans:
        if ref_kinds or atom_groups:
            ready_refs = _claim_ready_evidence_refs(
                plan,
                ref_kinds,
                atom_groups,
                ref_auth_modes=(
                    row.get("evidence_ref_auth_modes")
                    if isinstance(row.get("evidence_ref_auth_modes"), Mapping)
                    else {}
                ),
            )
            plan["claim_ready_evidence_refs"] = ready_refs
            plan["claim_ready"] = bool(ready_refs)
            if ready_refs and evidence_index:
                projection = _claim_projection(
                    row=enriched,
                    plan=plan,
                    ready_refs=ready_refs,
                    evidence_index=evidence_index,
                )
                plan["claim_projection"] = projection
                if not projection["can_submit_claim"]:
                    plan["claim_ready"] = False
                    plan["claim_ready_evidence_refs"] = []
                    plan["missing_evidence"] = list(
                        dict.fromkeys(
                            (
                                *_strings(plan.get("missing_evidence")),
                                *(
                                    [
                                        "read_claim_evidence_artifact"
                                        for _ in projection["unread_evidence_refs"]
                                    ]
                                ),
                                *(
                                    [
                                        "claim_evidence_record_missing"
                                        for _ in projection["missing_evidence_refs"]
                                    ]
                                ),
                            )
                        )
                    )
                    plan["next_action"] = projection["next_action"]
            if not ready_refs:
                available = {
                    _kind_key(group.get("kind"))
                    for group in atom_groups
                    if _strings(group.get("evidence_refs"))
                } | {
                    _kind_key(kind)
                    for kinds in ref_kinds.values()
                    for kind in kinds
                }
                plan["satisfied_evidence_kinds"] = [
                    kind
                    for kind in _strings(
                        [
                            *plan.get("required_evidence_kinds", []),
                            *plan.get("one_of_evidence_kinds", []),
                        ]
                    )
                    if _kind_key(kind) in available
                ]
                missing_required = [
                    kind
                    for kind in _strings(plan.get("required_evidence_kinds"))
                    if _kind_key(kind) not in available
                ]
                one_of = _strings(plan.get("one_of_evidence_kinds"))
                missing_one_of = (
                    list(one_of)
                    if one_of
                    and not available.intersection(
                        {_kind_key(kind) for kind in one_of}
                    )
                    else []
                )
                indexed_missing = list(
                    dict.fromkeys((*missing_required, *missing_one_of))
                )
                if indexed_missing:
                    plan["missing_evidence"] = indexed_missing
                    plan["next_action"] = (
                        "collect_one_of_required_effect_evidence"
                        if missing_one_of and not missing_required
                        else "collect_missing_proof_evidence"
                    )
                elif not _strings(plan.get("missing_evidence")):
                    plan["missing_evidence"] = ["complete_evidence_atom_group"]
                    plan["next_action"] = "complete_evidence_atom_group"
        else:
            # Legacy states may predate the per-reference fact index. Keep the
            # conservative union reading only when no index can be reconstructed.
            plan["claim_ready_evidence_refs"] = (
                list(_strings(row.get("evidence_refs")))
                if bool(plan.get("claim_ready"))
                else []
            )
    ready_classes = list(
        dict.fromkeys(
            str(plan.get("claim_class") or "")
            for plan in plans
            if bool(plan.get("claim_ready"))
        )
    )
    missing = list(
        dict.fromkeys(
            item
            for plan in plans
            for item in _strings(plan.get("missing_evidence"))
        )
    )
    enriched["proof_plans"] = plans
    enriched["claim_ready_classes"] = ready_classes
    enriched["missing_proof_evidence"] = missing
    enriched["claim_ready"] = bool(ready_classes)
    enriched["claim_ready_evidence_refs"] = list(
        dict.fromkeys(
            reference
            for plan in plans
            if bool(plan.get("claim_ready"))
            for reference in _strings(plan.get("claim_ready_evidence_refs"))
        )
    )
    enriched["claim_projections"] = [
        dict(plan["claim_projection"])
        for plan in plans
        if isinstance(plan.get("claim_projection"), Mapping)
    ]
    if plans and not ready_classes:
        enriched["next_action"] = "continue_proof"
    elif ready_classes:
        enriched["next_action"] = "submit_evidence_backed_claim"
    else:
        enriched["next_action"] = "declare_falsifiable_mechanism"
    return enriched


__all__ = [
    "PROOF_PLAN_SCHEMA_VERSION",
    "build_proof_plan",
    "browser_action_template",
    "enrich_opportunity_with_proof_plan",
]
