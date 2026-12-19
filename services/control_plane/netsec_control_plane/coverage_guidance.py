"""Model-facing coverage guidance.

One builder for "which classes still have no claim, and which input units nobody
has judged yet".  It reads only recorded facts -- the input points a web surface
assessment recorded and the judgement ledger's per-class claims -- and it is
*guidance*, not a work order: the model decides whether a gap is worth a
channel (and with which class).

It lives in its own module because both stages need it: the Host stage attaches
it to the run agent's guidance, and the Stage 1 web channel/work-order nodes need
the same facts.  Keeping one builder is what stops "which classes exist" from
drifting into two descriptions of the same thing.
"""

from __future__ import annotations

from typing import Any, Mapping
from urllib.parse import urlparse

from netsec_v2_contracts.class_names import canonical_class_name
from netsec_v2_contracts.input_semantics import context_only_input_reason
from netsec_agent_framework.host_coverage_contract import infer_mechanism_requirements

from .claim_sources import SOURCE_KINDS as _CLAIM_SOURCE_KINDS
from .claim_sources import source_kinds_used_by_tools
from .evidence_standard import EVIDENCE_SHAPE_QUESTIONS as _SHAPE_QUESTIONS
from .evidence_standard import EVIDENCE_SHAPE_VOCABULARY as _SHAPE_VOCABULARY


def open_hypothesis_records(events: list[Any] | tuple[Any, ...]) -> tuple[Any, ...]:
    """The run's unanswered hypotheses, newest identity per claim.

    Projected here rather than stored: the hypothesis ledger is derived from the
    same recorded facts the guidance already reads, so there is exactly one
    source and no second event to keep in sync.
    """

    from .hypothesis_ledger import ledger_from_events
    from .judgement_ledger import ledger_from_events as judgement_ledger_from_events

    ledger = ledger_from_events(
        tuple(events or ()),
        judgement_ledger=judgement_ledger_from_events(tuple(events or ())),
    )
    return tuple(record for record in ledger.records.values() if record.open)


def claim_source_kinds() -> tuple[str, ...]:
    """The canonical source kinds; kept behind a call so imports stay plain."""

    return _CLAIM_SOURCE_KINDS


# the shape vocabulary and the four questions have **one** home
#: (``evidence_standard``) -- re-exported here so existing readers keep working
#: without keeping a second copy that can drift.
EVIDENCE_SHAPE_VOCABULARY: tuple[str, ...] = _SHAPE_VOCABULARY
EVIDENCE_SHAPE_QUESTIONS: tuple[str, ...] = _SHAPE_QUESTIONS
#: Where a proof may come from -- the canonical list lives in ``claim_sources``
#:, so the guidance, the ledger and the report cannot drift apart.
SOURCE_KINDS: tuple[str, ...] = claim_source_kinds()
#: Bytes' worth of work orders: enough to act on, small enough to stay cacheable.
MAX_WORK_ORDERS = 8


def _canonical_endpoint(value: Any) -> str:
    """Match the Host loop's endpoint identity without importing its module."""

    text = str(value or "").strip()
    if not text:
        return ""
    try:
        parsed = urlparse(text)
    except ValueError:
        return ""
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return ""
    return (f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{parsed.path or '/'}").rstrip("/") or (
        f"{parsed.scheme.lower()}://{parsed.netloc.lower()}/"
    )


def _normalize_location(value: Any) -> str:
    location = str(value or "").strip().lower().replace("-", "_")
    return {
        "body": "body_form",
        "form": "body_form",
        "multipart": "upload",
        "file": "upload",
        "json": "body_json",
        "url": "query",
        "header": "headers",
        "path_param": "path",
    }.get(location, location)


def _coverage_key(row: Any) -> tuple[str, str, str, str]:
    if not isinstance(row, dict):
        return ("", "", "", "")
    return (
        _canonical_endpoint(row.get("endpoint")),
        str(row.get("method") or "GET").strip().upper(),
        _normalize_location(row.get("location")),
        str(row.get("name") or "").strip(),
    )


# These are context/observation labels, not vulnerability classes.  They may
# explain why a unit is applicable, but they must never create a proof gate.
_NON_CLAIM_CLASSES = frozenset(
    {
        "authentication",
        "authentication_surface",
        "coverage",
        "endpoint",
        "info",
        "information_disclosure",
        "login_interface",
        "other",
        "surface_observation",
        "target_review",
        "technology",
        "technology_context",
        "unknown",
        "unclassified",
        "waf",
    }
)

def _source_kinds_used(events: list[Any] | tuple[Any, ...]) -> list[str]:
    """Which of the four source kinds this run has actually reached for."""

    tool_ids = [
        str(getattr(event, "payload", {}).get("tool_id") or "")
        for event in events or ()
        if isinstance(getattr(event, "payload", None), dict)
    ]
    return source_kinds_used_by_tools(tool_ids)


def coverage_gap_guidance(events: list[Any] | tuple[Any, ...]) -> dict[str, Any]:
    try:
        from .judgement_ledger import ledger_from_events, summarize
    except Exception:  # noqa: BLE001 - guidance must never block a node
        return {}
    input_points: list[dict[str, Any]] = []
    context_only_inputs: list[dict[str, Any]] = []
    seen_inputs: set[tuple[str, str, str, str]] = set()
    discovered_endpoints: dict[str, dict[str, Any]] = {}
    visited_endpoints: set[str] = set()
    reviewed_endpoint_keys: set[tuple[str, str]] = set()

    def add_input(item: Any) -> None:
        if not isinstance(item, dict):
            return
        endpoint = _canonical_endpoint(item.get("endpoint"))
        name = str(item.get("name") or item.get("param") or "").strip()
        if not endpoint or not name:
            return
        location = _normalize_location(item.get("location"))
        key = (
            endpoint,
            str(item.get("method") or "GET").strip().upper(),
            location,
            name,
        )
        if key in seen_inputs:
            return
        seen_inputs.add(key)
        normalized = {
            **dict(item),
            "endpoint": key[0],
            "method": key[1],
            "location": key[2],
            "name": key[3],
        }
        reason = context_only_input_reason(normalized)
        if reason:
            context_only_inputs.append(
                {
                    "endpoint": key[0],
                    "method": key[1],
                    "location": key[2],
                    "name": key[3],
                    "basis": reason,
                }
            )
            return
        input_points.append(normalized)

    for event in events:
        event_type = str(getattr(event, "event_type", "") or "")
        payload = getattr(event, "payload", None)
        if not isinstance(payload, dict):
            continue
        body = payload.get("payload") if isinstance(payload.get("payload"), dict) else payload
        if event_type == "web_surface.assessed":
            for item in body.get("input_points") or ():
                add_input(item)
            continue
        # Host sessions discover authenticated forms, query parameters and API
        # fields after the Stage-1 snapshot was frozen.  The same ledger must
        # read those durable checkpoints or a run can find a module and still
        # claim coverage from only the pre-login page.
        for container in (
            body,
            body.get("state") if isinstance(body.get("state"), dict) else None,
            body.get("metadata") if isinstance(body.get("metadata"), dict) else None,
        ):
            if not isinstance(container, dict):
                continue
            for item in container.get("input_points") or ():
                add_input(item)
            for item in container.get("discovered_endpoints") or ():
                if not isinstance(item, dict):
                    continue
                endpoint = _canonical_endpoint(item.get("endpoint"))
                if endpoint:
                    discovered_endpoints.setdefault(endpoint, dict(item))
            for item in container.get("visited_endpoints") or ():
                endpoint = _canonical_endpoint(item)
                if endpoint:
                    visited_endpoints.add(endpoint)
            for item in container.get("surface_review_records") or ():
                if not isinstance(item, dict) or not item.get("basis"):
                    continue
                endpoint = _canonical_endpoint(item.get("endpoint"))
                method = str(item.get("method") or "GET").strip().upper()
                if endpoint and (item.get("reason") or item.get("disposition")):
                    reviewed_endpoint_keys.add((endpoint, method))
    if not input_points and not discovered_endpoints:
        return {}
    ledger = ledger_from_events(tuple(events))
    summary = summarize(ledger)
    claim_counts = {
        canonical_class_name(name): int(count or 0)
        for name, count in (summary.get("claims_by_class") or {}).items()
    }
    semantic_hints = infer_mechanism_requirements(input_points)
    semantic_units_by_class: dict[str, list[dict[str, Any]]] = {}
    semantic_units: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}
    for hint in semantic_hints:
        unit = hint.get("unit") if isinstance(hint.get("unit"), Mapping) else {}
        class_name = canonical_class_name(hint.get("class"))
        endpoint = str(unit.get("endpoint") or "").strip()
        name = str(unit.get("name") or "").strip()
        if not class_name or not endpoint or not name:
            continue
        normalized_unit = {
            "endpoint": endpoint[:200],
            "method": str(unit.get("method") or "GET").strip().upper(),
            "location": str(unit.get("location") or "").strip().lower(),
            "name": name[:80],
        }
        identity = (
            endpoint,
            normalized_unit["method"],
            normalized_unit["location"],
            normalized_unit["name"],
            class_name,
        )
        semantic_units.setdefault(identity, {"unit": normalized_unit, "class": class_name, "why": str(hint.get("why") or "")})
        semantic_units_by_class.setdefault(class_name, []).append(normalized_unit)
    reviewed_keys = {
        (
            str((record.applicability or {}).get("endpoint") or ""),
            str((record.applicability or {}).get("method") or "GET").upper(),
            str((record.applicability or {}).get("location") or "").lower(),
            str((record.applicability or {}).get("name") or ""),
        )
        for record in ledger.records.values()
        if record.record_type == "applicability"
    }
    unreviewed = [
        item
        for item in input_points
        if (
            str(item.get("endpoint") or ""),
            str(item.get("method") or "GET").upper(),
            str(item.get("location") or "").lower(),
            str(item.get("name") or ""),
        )
        not in reviewed_keys
    ]
    # a coverage reading is only actionable once it names a unit, says what
    # shape of proof would settle it, where that proof may come from, and why it is
    # still open.  The classes come from the model's own applicability records when
    # it made any (A8), and from the floor otherwise -- and that difference is
    # stated per row rather than flattened.
    model_classes: dict[tuple[str, str, str, str], list[str]] = {}
    narrowed: dict[tuple[str, str, str, str], list[str]] = {}
    for record in ledger.records.values():
        if record.record_type != "applicability":
            continue
        applicability = record.applicability or {}
        key = _coverage_key(applicability)
        classes = [
            canonical_class_name(item)
            for item in (applicability.get("classes") or [])
            if str(item).strip()
            and canonical_class_name(item) not in _NON_CLAIM_CLASSES
        ]
        if classes:
            model_classes[key] = classes
        excluded = [
            canonical_class_name(item)
            for item in (applicability.get("narrowed") or [])
            if str(item).strip()
        ]
        if (
            excluded
            and str(applicability.get("reason") or "").strip()
            and applicability.get("basis")
            and all(
                canonical_class_name(value)
                not in {"true", "false", "yes", "no", "n/a", "na", "none", "null"}
                for value in excluded
            )
        ):
            narrowed[key] = excluded
    for key, declared_classes in model_classes.items():
        unit = {
            "endpoint": key[0][:200],
            "method": key[1],
            "location": key[2],
            "name": key[3][:80],
        }
        for class_name in declared_classes:
            if class_name in (narrowed.get(key) or ()):
                continue
            identity = (*key, class_name)
            semantic_units.setdefault(
                identity,
                {
                    "unit": unit,
                    "class": class_name,
                    "why": "model-declared applicability",
                    "class_basis": "model",
                },
            )
            semantic_units_by_class.setdefault(class_name, []).append(unit)
    untried = [
        {"class": name, "units": len({
            (row["endpoint"], row["method"], row["location"], row["name"])
            for row in units
        })}
        for name, units in semantic_units_by_class.items()
        if not claim_counts.get(name, 0)
    ]
    untried.sort(key=lambda row: (-row["units"], row["class"]))
    samples = [
        {
            "class": row["class"],
            **row["unit"],
        }
        for row in list(semantic_units.values())[:5]
        if row["class"] in {item["class"] for item in untried}
    ]
    source_kinds = _source_kinds_used(events)
    shape_block = {
        "vocabulary": list(EVIDENCE_SHAPE_VOCABULARY),
        "questions": list(EVIDENCE_SHAPE_QUESTIONS),
    }
    work_orders: list[dict[str, Any]] = []
    coverage_requirements: list[dict[str, Any]] = []
    claimed_classes = {
        str(name) for name, count in claim_counts.items() if count
    }
    # This is the complete *model-declared* finish-gate ledger, not the
    # prompt-sized sample.  Structural floor rows remain exploration
    # suggestions in ``work_orders``; they are not a mandatory Cartesian
    # product of every input and every known vulnerability class.  A model that
    # has not reviewed a unit yet is covered by ``unreviewed_units`` below, and
    # once it records applicable classes those class/unit rows become this gate.
    for key, declared_classes in model_classes.items():
        unit = {
            "endpoint": key[0],
            "method": key[1],
            "location": key[2],
            "name": key[3],
        }
        for class_name in declared_classes:
            if class_name in (narrowed.get(key) or ()):
                continue
            if len(coverage_requirements) >= 256:
                break
            coverage_requirements.append(
                {
                    "unit": dict(unit),
                    "class": class_name,
                    "class_basis": "model",
                }
            )
        if len(coverage_requirements) >= 256:
            break
    for semantic in semantic_units.values():
        class_name = str(semantic["class"])
        if class_name not in {row["class"] for row in untried}:
            continue
        unit = dict(semantic["unit"])
        for unit_index, unit in enumerate((unit,)):
            key = (
                unit["endpoint"],
                unit["method"],
                unit["location"],
                unit["name"],
            )
            declared = model_classes.get(key)
            if class_name in (narrowed.get(key) or ()):
                # The model narrowed this unit away from the floor's suggestion:
                # respect it, and say so (the narrowing is what A8 asked for).
                continue
            if unit_index >= 3:
                continue
            reasons = ["该类有可承载的输入单元但没有任何 claim（未测）"]
            if key not in model_classes:
                reasons.append("该单元还没有适用性判读（观测语义建议）")
            if class_name in (narrowed.get(key) or ()):
                reasons.append("模型曾收窄该单元，模型可自行改判")
            work_orders.append(
                {
                    "unit": dict(unit),
                    "class": class_name,
                    "class_basis": str(
                        semantic.get("class_basis")
                        or ("model" if declared else "surface_semantics")
                    ),
                    "evidence_shape": "unspecified（由你给出并写明）",
                    "sources": list(source_kinds) or ["skill", "knowledge", "online_search"],
                    "why_untested": "；".join(reasons),
                }
            )
            if len(work_orders) >= MAX_WORK_ORDERS:
                break
        if len(work_orders) >= MAX_WORK_ORDERS:
            break
    return {
        "untried_classes": untried[:12],
        "untried_class_count": len(untried),
        "samples": samples[:5],
        "work_orders": work_orders,
        "work_order_count": len(work_orders),
        # The model-facing workbench is bounded to keep prompts cacheable.  The
        # finish gate needs the complete bounded floor, not only the first few
        # examples, or a run can close while a later unit/class pair is still
        # untried.
        "coverage_requirements": coverage_requirements,
        "coverage_requirement_count": len(coverage_requirements),
        "evidence_shape": shape_block,
        "sources_available": list(SOURCE_KINDS),
        "sources_used_in_this_run": source_kinds,
        "claimed_class_count": len(claimed_classes),
        # Units nobody has judged: the floor says a class applies, but no model
        # applicability record exists, so the honest state is "unreviewed" (not
        # "no class applies").  Asking for the records is what keeps the table
        # from being the only decision-maker.
        # List every unreviewed unit (bounded), not five samples: the ask is
        # "one record per unit", and r15 showed the model judging 3 of 46 when it
        # was shown a sample -- it answers the question it can see.  The keys are
        # what the record must echo, so the model needs all of them, not a taste.
        "unreviewed_units": [
            {
                "endpoint": str(item.get("endpoint") or "")[:200],
                "location": str(item.get("location") or ""),
                "name": str(item.get("name") or "")[:80],
                "method": str(item.get("method") or "GET").upper(),
            }
            for item in unreviewed[:40]
        ],
        "unreviewed_unit_count": len(unreviewed),
        "request": (
            "请为每个输入单元给出 applicability_records（字段：endpoint/method/location/name、"
            "classes、basis（引用的观察事实或证据 ref）、narrowed（如需收窄）、reason）。"
            "classes 与 narrowed 都必须是精确类 code 数组；narrowed 不能写 true/false。"
            "收窄必须写出观察事实（如无回显/无 sink/认证态一致），否则视为未判读。"
        ),
        "input_point_count": len(input_points),
        "context_only_input_units": context_only_inputs[:40],
        "context_only_input_count": len(context_only_inputs),
        "discovered_endpoint_count": len(discovered_endpoints),
        "visited_endpoint_count": len(visited_endpoints),
        "reviewed_endpoint_count": len(reviewed_endpoint_keys),
        "unvisited_endpoints": [
            {
                "endpoint": endpoint,
                "method": str(row.get("method") or "GET").upper(),
                "source_ref": str(row.get("source_ref") or ""),
            }
            for endpoint, row in list(discovered_endpoints.items())[:40]
            if endpoint not in visited_endpoints
            and (endpoint, str(row.get("method") or "GET").upper())
            not in reviewed_endpoint_keys
        ],
        "unvisited_endpoint_count": sum(
            1
            for endpoint, row in discovered_endpoints.items()
            if endpoint not in visited_endpoints
            and (endpoint, str(row.get("method") or "GET").upper())
            not in reviewed_endpoint_keys
        ),
        # the run's own unanswered hypotheses are the most specific work
        # orders there are -- each already names what evidence would settle it.
        # They are projected from the recorded facts (no new events), so the
        # guidance and the ledger cannot disagree.
        "open_hypotheses": [
            {
                "hypothesis_id": record.hypothesis_id,
                "claim": record.claim[:240],
                "target": record.target_binding[:240],
                "class": record.claim_class,
                "evidence_criteria": list(record.evidence_criteria[:4]),
                "status": record.status,
            }
            for record in open_hypothesis_records(events)[:12]
        ],
        "open_hypothesis_count": len(open_hypothesis_records(events)),
        "note": (
            "work_orders 只列「要证明什么 + 可用来源」：候选由已观察字段/路径/类型语义和模型声明产生，"
            "不存在输入 × 预置漏洞类的笛卡尔积；证据形状由你给出，平台不指定路径/载荷。"
            "这些是作业单素材，是否开工单仍由你决定"
        ),
    }
