"""Web-assessment service observation normalization."""

from __future__ import annotations

from typing import Any
from .mission_identity import (
    stable_product_id,
)


def _coerce_web_surface_service_observations(
    raw_assessment: dict[str, Any],
    *,
    resolve_asset_id: Any = None,
    resolve_evidence_ref: Any = None,
) -> dict[str, Any]:
    """Coerce model-friendly shapes back into the strict Web assessment contract.

    Models routinely emit ``service_observations`` as plain text lines, put
    advisory evidence ids (strings) into ``evidence_refs`` arrays, and write
    relations as ``{from, relation, to}`` instead of ``AssetRelation``
    objects.  Rejecting the whole assessment on any of these alone would burn
    contract retries and hide otherwise valid coverage; normalize them so the
    rest of the contract can commit.
    """

    if not isinstance(raw_assessment, dict):
        return raw_assessment

    def _contract_refs(value: Any) -> list[dict[str, Any]]:
        result: list[dict[str, Any]] = []
        for ref in value if isinstance(value, (list, tuple)) else ():
            if isinstance(ref, dict):
                result.append(dict(ref))
                continue
            if resolve_evidence_ref is None:
                continue
            resolved = resolve_evidence_ref(str(ref or "").strip())
            if isinstance(resolved, dict):
                result.append(dict(resolved))
        return result

    surface = raw_assessment.get("web_surface")
    if isinstance(surface, dict):
        observations = surface.get("service_observations")
        if isinstance(observations, list):
            urls = tuple(str(item) for item in surface.get("urls") or () if str(item))
            normalized: list[dict[str, Any]] = []
            for index, item in enumerate(observations):
                if isinstance(item, dict):
                    item = dict(item)
                    refs = item.get("evidence_refs")
                    if isinstance(refs, list):
                        # String entries are advisory evidence ids from the
                        # model; authoritative EvidenceReference records live
                        # at assessment level.  Dropping the strings keeps the
                        # observation valid.
                        item["evidence_refs"] = _contract_refs(refs)
                    normalized.append(item)
                    continue
                text = str(item or "").strip()
                if not text:
                    continue
                normalized.append(
                    {
                        "service_id": f"obs-{index}",
                        "host": "target",
                        "port": None,
                        "service": "http",
                        "scheme": "http",
                        "url": urls[0] if urls else None,
                        "status_code": None,
                        "title": text[:300],
                        "technologies": [],
                        "source_tool": "llm_observation",
                        "evidence_refs": [],
                    }
                )
            surface["service_observations"] = normalized

    findings = raw_assessment.get("candidate_findings")
    if isinstance(findings, list):
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            refs = finding.get("evidence_refs")
            if isinstance(refs, list):
                finding["evidence_refs"] = _contract_refs(refs)

    top_level_refs = raw_assessment.get("evidence_refs")
    if isinstance(top_level_refs, list):
        raw_assessment["evidence_refs"] = _contract_refs(top_level_refs)

    relations = raw_assessment.get("relations")
    if isinstance(relations, list):
        normalized_relations: list[dict[str, Any]] = []
        for index, relation in enumerate(relations):
            if not isinstance(relation, dict):
                continue
            normalized = {
                str(key).strip().lower(): value for key, value in relation.items()
            }
            src = str(
                normalized.get("from_asset_id")
                or normalized.get("from")
                or normalized.get("source")
                or normalized.get("source_asset")
                or ""
            ).strip()
            dst = str(
                normalized.get("to_asset_id")
                or normalized.get("to")
                or normalized.get("target")
                or normalized.get("target_asset")
                or ""
            ).strip()
            rel_type = (
                str(
                    normalized.get("relation_type")
                    or normalized.get("relation")
                    or normalized.get("type")
                    or ""
                )
                .strip()
                .lower()
            )
            if src and dst and rel_type:
                src_id = resolve_asset_id(src) if resolve_asset_id else ""
                dst_id = resolve_asset_id(dst) if resolve_asset_id else ""
                if not (src_id and dst_id and rel_type):
                    continue
                evidence_refs = normalized.get("evidence_refs")
                normalized_relations.append(
                    {
                        "relation_id": str(
                            normalized.get("relation_id")
                            or stable_product_id(
                                "asset_relation",
                                src_id,
                                dst_id,
                                rel_type,
                            )
                        ),
                        "from_asset_id": src_id,
                        "to_asset_id": dst_id,
                        "relation_type": rel_type,
                        "confidence": float(normalized.get("confidence") or 1.0),
                        # A model may cite advisory evidence ids here.  Relation
                        # identity comes from the asset/type facts, so an
                        # unresolved advisory citation must not erase the edge;
                        # the durable EvidenceReference records stay on the
                        # assessment and are bound separately.
                        "evidence_refs": _contract_refs(evidence_refs),
                    }
                )
            else:
                normalized_relations.append(relation)
        raw_assessment["relations"] = normalized_relations
    return raw_assessment
