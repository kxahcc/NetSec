from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

import hashlib
import json
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote
from netsec_v2_contracts import (
    ContractViolation,
)
from .cve_intel import (
    CveLookupRequest,
    CveLookupResponse,
    _load_curated_table,
    _merge_into_curated,
    _read_learned_entries,
    _write_learned_entries,
    lookup_cve_candidates,
)
from .app_helpers import (
    _cve_candidates_from_mcp_payload,
    _post_json_urllib,
)

#: Upstream/transport failures inside the MCP server's own provider call.  The
#: server answers with ``isError=true`` and a text like "Error: fetch failed"
# after ~11s (measured on the r10 acceptance run, twice, for the same tool).
#: Retrying another keyword cannot help -- the provider is unreachable for all
#: of them -- so the lookup stops and falls through to the local store instead
#: of paying the timeout per keyword.  A live re-check of the same call returned
#: 44 CVEs in 1.3s, which is what makes this classification (transient provider
#: failure) rather than a connector defect.
_MCP_TRANSPORT_FAILURE_MARKERS = (
    "fetch failed",
    "econnrefused",
    "econnreset",
    "etimedout",
    "socket hang up",
    "network error",
    "getaddrinfo",
    "temporarily unavailable",
)


def _lookup_target(request: CveLookupRequest) -> str:
    """Which unit this fingerprint was taken from, when the caller said so.

    The snapshot is written by the model, so several spellings arrive; the reader
    accepts the ones a model actually uses and leaves the value empty rather than
    guessing -- an obligation must never be anchored to a unit the run did not name.
    """

    snapshot = request.fingerprint_snapshot if isinstance(request.fingerprint_snapshot, dict) else {}
    for key in ("url", "endpoint", "target", "host", "asset", "asset_id"):
        value = " ".join(str(snapshot.get(key) or "").split())[:240]
        if value:
            return value
    return ""


def _mcp_payload_is_transport_failure(payload: dict[str, Any]) -> bool:
    """True when the MCP server reported its *upstream* call as failed."""

    candidate = payload.get("result") if isinstance(payload.get("result"), dict) else None
    if candidate is None:
        # The control-plane response carries the MCP envelope as a JSON string
        # preview when the caller asked for a bounded response.
        preview = payload.get("response_preview")
        parsed: Any = None
        if isinstance(preview, str) and preview.strip():
            try:
                parsed = json.loads(preview)
            except (TypeError, ValueError):
                parsed = None
        candidate = parsed if isinstance(parsed, dict) else {}
    texts = [
        str(item.get("text") or "")
        for item in (candidate.get("content") or ())
        if isinstance(item, dict)
    ]
    blob = " ".join(texts).casefold()
    return any(marker in blob for marker in _MCP_TRANSPORT_FAILURE_MARKERS)




def register_cve_intel_routes(
    app: Any,
    *,
    _require_admin: Any,
    active_cve_intel_store: Any,
    active_mcp_connector_store: Any,
    active_settings: Any,
    active_store: Any,
) -> None:
    @app.post(
        "/engagements/{engagement_id}/cve-intel:lookup",
        response_model=CveLookupResponse,
    )
    def lookup_cve_intel(
        engagement_id: str,
        request: CveLookupRequest,
    ) -> CveLookupResponse:
        active_store.get_engagement(engagement_id)
        def _mcp_knowledge_lookup(component: str, version: str) -> list[dict[str, Any]]:
            """Ask the approved cve MCP connector for product-level candidates."""

            try:
                connector = active_mcp_connector_store.get_connector_document("cve")
                if not connector.enabled or connector.approval_status != "approved":
                    return []
                schemas = active_mcp_connector_store.list_tool_schema_documents("cve")
            except Exception:  # noqa: BLE001 - MCP is an optional enrichment source
                return []
            tool = next(
                (item for item in schemas if item.tool_name == "cve_by_product"),
                next((item for item in schemas if item.tool_name == "nvd_search"), None),
            )
            if tool is None:
                return []
            host = active_settings.host if active_settings.host in {"127.0.0.1", "localhost"} else "127.0.0.1"
            base_url = f"http://{host}:{active_settings.port}"
            keyword_candidates = [
                component,
                component.replace("-", " "),
                f"{component} {version}".strip(),
            ]
            keyword_candidates = list(dict.fromkeys(item for item in keyword_candidates if item))
            for keyword in keyword_candidates:
                try:
                    response = _post_json_urllib(
                        (
                            f"{base_url}/engagements/{quote(engagement_id, safe='')}/"
                            f"mcp-connectors/cve/tools/{quote(tool.tool_name, safe='')}:call"
                        ),
                        {
                            "agent_role": "web_asset_intelligence",
                            "current_phase": "vulnerability_hypothesis",
                            "arguments": {"keyword": keyword, "limit": 5},
                            "dry_run": False,
                            "confirmed": True,
                            "risk_mode": "safe_mode",
                            "actor_id": "cve_intel_lookup",
                            "reason": f"fingerprint-to-CVE lookup for {keyword}",
                            "timeout_seconds": 15.0,
                            "redact_response": True,
                            "max_response_chars": 12000,
                        },
                        timeout=20.0,
                    )
                except Exception:  # noqa: BLE001 - enrichment must never break lookup
                    continue
                if str(response.get("status") or "") != "called" or str(response.get("decision") or "") != "allow":
                    continue
                if _mcp_payload_is_transport_failure(response):
                    # The provider is unreachable for every keyword, so stop
                    # instead of paying the same timeout again and fall through
                    # to the local curated/learned table.
                    break
                candidates = _cve_candidates_from_mcp_payload(response)
                # One successful upstream answer is enough.  Asking every
                # keyword variant after an empty result turned an optional
                # enrichment into three sequential timeouts.
                return candidates
            return []

        try:
            response = active_cve_intel_store.lookup(
                engagement_id,
                request,
                knowledge_lookup=_mcp_knowledge_lookup,
            )
        except Exception:
            # The durable cache is an optimization, never the result authority.
            # If its write path fails, return the reviewed local baseline and
            # let the tool layer expose the degraded source.
            local_candidates = lookup_cve_candidates(
                request.component,
                request.version,
                knowledge_lookup=None,
            )
            response = CveLookupResponse(
                engagement_id=engagement_id,
                component=request.component,
                version=request.version,
                candidates=local_candidates,
                count=len(local_candidates),
                cached=False,
                source="local_curated_degraded",
            )
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="cve_intel.looked_up",
            actor=request.actor_id,
            payload={
                "schema_version": "netsec.cve_intel_event/1",
                "component": response.component,
                "version": response.version,
                "candidate_count": response.count,
                "cached": response.cached,
                "cve_ids": [item.get("cve_id") for item in response.candidates],
                # C17: the unit the fingerprint was taken from, and the classes the
                # caller asked about.  Without these two the run can record that it
                # looked something up but not turn the result into work, which is how
                # "intel was consulted" stayed invisible to the obligation ledger.
                "target": _lookup_target(request),
                "expected_classes": list(request.expected_classes or ()),
                "matched_fingerprint": str(
                    (
                        (response.candidates[0] or {}).get("matched_fingerprint")
                        if response.candidates
                        else ""
                    )
                    or ""
                )[:600],
            },
        )
        return response
    @app.get("/engagements/{engagement_id}/cve-intel")
    def list_cve_intel(engagement_id: str) -> dict[str, Any]:
        active_store.get_engagement(engagement_id)
        candidates = tuple(
            candidate.model_dump(mode="json")
            for candidate in active_cve_intel_store.list_candidates(engagement_id)
        )
        return {
            "engagement_id": engagement_id,
            "candidates": candidates,
            "count": len(candidates),
        }
    @app.get("/cve-intel/learned")
    def list_learned_cve_entries() -> dict[str, Any]:
        _require_admin()
        entries = list(_read_learned_entries())
        # The reviewed baseline is part of the governance surface: show it as
        # already approved so operators manage one list instead of hunting
        # between files.  Learned (approved) entries win over baseline rows.
        approved_seen: set[tuple[str, str]] = set()
        for entry in entries:
            if str(entry.get("status") or "") != "approved":
                continue
            component = str(entry.get("component") or "").strip().lower()
            for cve in (entry.get("cves") or ()):
                if isinstance(cve, dict):
                    approved_seen.add((component, str(cve.get("id") or "")))
        for row in _load_curated_table():
            component = str(row.get("component") or "").strip().lower()
            cves = [
                cve
                for cve in (row.get("cves") or ())
                if isinstance(cve, dict)
                and (component, str(cve.get("id") or "")) not in approved_seen
            ]
            if not cves:
                continue
            entries.append(
                {
                    "entry_id": "baseline-" + hashlib.sha256(f"cve:{component}".encode()).hexdigest()[:16],
                    "component": row.get("component"),
                    "versions": list(row.get("versions") or ()),
                    "cves": cves,
                    "source": "baseline",
                    "status": "approved",
                    "learned_at": "",
                }
            )
        return {"entries": entries, "count": len(entries)}
    @app.post("/cve-intel/learned/{entry_id}:approve")
    def approve_learned_cve_entry(entry_id: str) -> dict[str, Any]:
        _require_admin()
        entries = _read_learned_entries()
        target = next((e for e in entries if e.get("entry_id") == entry_id), None)
        if target is None:
            raise ContractViolation(f"unknown learned CVE entry {entry_id}")
        if str(target.get("status") or "") != "approved":
            # Approval means the mapping becomes part of the reviewed baseline
            # file (configs/shared/cve-curated.json), not just a runtime flag.
            _merge_into_curated(
                str(target.get("component") or ""),
                [str(v) for v in (target.get("versions") or ())],
                [dict(c) for c in (target.get("cves") or ()) if isinstance(c, dict)],
            )
            target["status"] = "approved"
            target["reviewed_at"] = datetime.now(timezone.utc).isoformat()
            target["reviewed_by"] = "operator"
            _write_learned_entries(entries)
        return {"entry_id": entry_id, "status": "approved", "baseline": "configs/shared/cve-curated.json"}
    @app.post("/cve-intel/learned/{entry_id}:reject")
    def reject_learned_cve_entry(entry_id: str) -> dict[str, Any]:
        _require_admin()
        entries = _read_learned_entries()
        if not any(e.get("entry_id") == entry_id for e in entries):
            raise ContractViolation(f"unknown learned CVE entry {entry_id}")
        entries = [e for e in entries if e.get("entry_id") != entry_id]
        _write_learned_entries(entries)
        return {"entry_id": entry_id, "status": "rejected"}
