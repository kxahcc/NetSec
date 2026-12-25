from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from netsec_runtime_v3_contracts import (
    CapabilityPackDefinition,
    CapabilityProviderKind,
)

from agent.kernel.arguments import CapabilityArgumentError
from agent.tools.capability_pack_support import (
    bounded_int,
    bounded_text,
    descriptor,
    safe_url,
)
from agent.tools.capability_packs import CapabilityPack
from agent.verification.evidence_artifact_support import (
    load_utf_text_input,
    parse_json_document,
    redact_evidence_text,
    redact_evidence_value,
)


SARIF_TEXT_LIMIT = 8 * 1024 * 1024
SARIF_RESULT_LIMIT = 1000
SARIF_RUN_LIMIT = 256
SARIF_RULE_LIMIT = 512
SARIF_LOCATIONS_LIMIT = 16
SARIF_CODE_FLOWS_LIMIT = 8
SARIF_CODE_FLOW_LOCATIONS_LIMIT = 32
OSV_TEXT_LIMIT = 8 * 1024 * 1024
OSV_RECORD_LIMIT = 1000
OSV_LIST_LIMIT = 64
OSV_VERSION_LIMIT = 256
OSV_ISSUE_LIMIT = 64
_OSV_SCHEMA = re.compile(r"^1\.\d+(?:\.\d+)?$")


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _sequence(value: Any) -> list[Any]:
    return list(value) if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)) else []


def _optional_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    raw = bounded_text(value, 64)
    if not raw:
        return None
    try:
        return int(raw, 10)
    except ValueError:
        return None


def _string_list(value: Any, limit: int = OSV_LIST_LIMIT) -> tuple[list[str], bool]:
    items = _sequence(value)
    projected = [redact_evidence_text(item, 512) for item in items[:limit]]
    return projected, len(items) > limit


def _sarif_message_text(value: Any, limit: int = 1024) -> str:
    if isinstance(value, Mapping):
        return redact_evidence_text(value.get("text") or value.get("markdown"), limit)
    return redact_evidence_text(value, limit)


def _sarif_region(region: Any) -> dict[str, Any]:
    item = _mapping(region)
    return {
        "start_line": _optional_int(item.get("startLine")),
        "start_column": _optional_int(item.get("startColumn")),
        "end_line": _optional_int(item.get("endLine")),
        "end_column": _optional_int(item.get("endColumn")),
        "snippet_present": item.get("snippet") is not None,
    }


def _sarif_location(value: Any) -> dict[str, Any]:
    location = _mapping(value)
    physical = _mapping(location.get("physicalLocation"))
    artifact = _mapping(physical.get("artifactLocation"))
    return {
        "uri": safe_url(artifact.get("uri")),
        "uri_base_id": bounded_text(artifact.get("uriBaseId"), 128),
        "region": _sarif_region(physical.get("region")),
        "message": _sarif_message_text(location.get("message"), 512),
    }


def _sarif_rule(
    value: Any,
    *,
    run_index: int,
    fallback_index: int,
) -> dict[str, Any]:
    rule = _mapping(value)
    description = _mapping(rule.get("shortDescription"))
    default_config = _mapping(rule.get("defaultConfiguration"))
    properties = _mapping(rule.get("properties"))
    tags, tags_truncated = _string_list(properties.get("tags"), 32)
    return {
        "run_index": run_index,
        "index": fallback_index,
        "id": bounded_text(rule.get("id"), 256),
        "name": bounded_text(rule.get("name"), 256),
        "short_description": _sarif_message_text(description, 512),
        "default_level": bounded_text(default_config.get("level"), 64),
        "help_uri": safe_url(rule.get("helpUri")),
        "tags": sorted(set(tags)),
        "truncated": tags_truncated,
    }


def _sarif_fingerprint(value: Any) -> tuple[list[str], str]:
    fingerprints = _mapping(value)
    keys = sorted(str(key) for key in fingerprints)[:32]
    if not fingerprints:
        return keys, ""
    encoded = json.dumps(
        {key: fingerprints[key] for key in sorted(fingerprints, key=str)},
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return keys, hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _sarif_code_flows(value: Any) -> tuple[list[list[dict[str, Any]]], bool]:
    flows = _sequence(value)
    result: list[list[dict[str, Any]]] = []
    truncated = len(flows) > SARIF_CODE_FLOWS_LIMIT
    for flow in flows[:SARIF_CODE_FLOWS_LIMIT]:
        steps: list[dict[str, Any]] = []
        for thread_flow in _sequence(_mapping(flow).get("threadFlows"))[:SARIF_CODE_FLOWS_LIMIT]:
            for step in _sequence(_mapping(thread_flow).get("locations")):
                if len(steps) >= SARIF_CODE_FLOW_LOCATIONS_LIMIT:
                    truncated = True
                    break
                location = _sarif_location(_mapping(step).get("location"))
                location["step"] = len(steps)
                steps.append(location)
            if len(steps) >= SARIF_CODE_FLOW_LOCATIONS_LIMIT:
                break
        result.append(steps)
    return result, truncated


def _sarif_result(value: Any, *, run_index: int, rule: Mapping[str, Any]) -> tuple[dict[str, Any], bool]:
    result = _mapping(value)
    raw_locations = _sequence(result.get("locations"))
    locations = [_sarif_location(item) for item in raw_locations[:SARIF_LOCATIONS_LIMIT]]
    code_flows, flows_truncated = _sarif_code_flows(result.get("codeFlows"))
    raw_suppressions = _sequence(result.get("suppressions"))
    suppressions = [
        {
            "kind": bounded_text(_mapping(item).get("kind"), 64),
            "status": bounded_text(_mapping(item).get("status"), 64),
            "justification": redact_evidence_text(
                _mapping(item).get("justification"), 512
            ),
        }
        for item in raw_suppressions[:16]
    ]
    related_locations = _sequence(result.get("relatedLocations"))
    partial_keys, fingerprint = _sarif_fingerprint(result.get("partialFingerprints"))
    level = bounded_text(result.get("level"), 64) or bounded_text(
        rule.get("default_level"), 64
    )
    row = {
        "run_index": run_index,
        "rule_id": bounded_text(result.get("ruleId"), 256)
        or bounded_text(_mapping(result.get("rule")).get("id"), 256),
        "rule_index": _optional_int(result.get("ruleIndex")),
        "kind": bounded_text(result.get("kind"), 64),
        "level": level,
        "message": _sarif_message_text(result.get("message"), 2048),
        "locations": locations,
        "related_locations": [
            _sarif_location(item)
            for item in related_locations[:SARIF_LOCATIONS_LIMIT]
        ],
        "code_flows": code_flows,
        "suppressions": suppressions,
        "partial_fingerprint_keys": partial_keys,
        "fingerprint_sha256": fingerprint,
        "truncated": bool(
            len(raw_locations) > SARIF_LOCATIONS_LIMIT
            or len(raw_suppressions) > 16
            or len(related_locations) > SARIF_LOCATIONS_LIMIT
            or flows_truncated
        ),
    }
    return row, row["truncated"]


def _semgrep_to_sarif(document: Mapping[str, Any]) -> tuple[dict[str, Any], list[str]]:
    raw_results = _sequence(document.get("results"))
    severity = {
        "ERROR": "error",
        "WARNING": "warning",
        "INFO": "note",
    }
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for raw in raw_results[: SARIF_RESULT_LIMIT * 4]:
        result = _mapping(raw)
        rule_id = bounded_text(result.get("check_id"), 256)
        if not rule_id:
            continue
        extra = _mapping(result.get("extra"))
        rules_by_id.setdefault(
            rule_id,
            {
                "id": rule_id,
                "shortDescription": {
                    "text": _sarif_message_text(extra.get("message"), 512)
                },
                "defaultConfiguration": {
                    "level": severity.get(
                        bounded_text(extra.get("severity"), 32).upper(),
                        "warning",
                    )
                },
            },
        )
        start = _mapping(result.get("start"))
        end = _mapping(result.get("end"))
        fingerprint = bounded_text(extra.get("fingerprint"), 512)
        if not fingerprint:
            fingerprint = hashlib.sha256(
                (
                    rule_id
                    + "|"
                    + bounded_text(result.get("path"), 1024)
                    + "|"
                    + str(_optional_int(start.get("line")) or "")
                    + "|"
                    + _sarif_message_text(extra.get("message"), 2048)
                ).encode("utf-8")
            ).hexdigest()
        results.append(
            {
                "ruleId": rule_id,
                "level": severity.get(
                    bounded_text(extra.get("severity"), 32).upper(),
                    "warning",
                ),
                "message": {"text": _sarif_message_text(extra.get("message"), 2048)},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": safe_url(result.get("path")),
                            },
                            "region": {
                                "startLine": _optional_int(start.get("line")),
                                "startColumn": _optional_int(start.get("col")),
                                "endLine": _optional_int(end.get("line")),
                                "endColumn": _optional_int(end.get("col")),
                            },
                        }
                    }
                ],
                "partialFingerprints": {"semgrepFingerprint": fingerprint},
            }
        )
    errors = [
        redact_evidence_text(_mapping(item).get("message") or item, 512)
        for item in _sequence(document.get("errors"))[:64]
    ]
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Semgrep",
                        "version": bounded_text(document.get("version"), 64),
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }, errors


def inspect_sarif(arguments: Mapping[str, Any], workspace: Path) -> Mapping[str, Any]:
    text, source = load_utf_text_input(
        arguments,
        workspace,
        max_bytes=SARIF_TEXT_LIMIT,
        label="SARIF report",
    )
    document = parse_json_document(text, "SARIF report")
    if not isinstance(document, Mapping):
        raise CapabilityArgumentError("SARIF report root must be an object")
    requested_format = bounded_text(arguments.get("format"), 32).casefold() or "auto"
    if requested_format not in {"auto", "sarif", "semgrep"}:
        raise CapabilityArgumentError("SARIF format must be auto, sarif or semgrep")
    semgrep_errors: list[str] = []
    if requested_format == "semgrep" or (
        requested_format == "auto"
        and isinstance(document.get("results"), list)
        and "runs" not in document
    ):
        document, semgrep_errors = _semgrep_to_sarif(document)
        requested_format = "semgrep"
    else:
        requested_format = "sarif"
    version = bounded_text(document.get("version"), 32)
    if version != "2.1.0":
        raise CapabilityArgumentError("SARIF inspection supports version 2.1.0")
    raw_runs = _sequence(document.get("runs"))
    if not isinstance(document.get("runs"), list):
        raise CapabilityArgumentError("SARIF report runs must be a list")
    limit = bounded_int(
        arguments,
        "limit",
        default=200,
        minimum=1,
        maximum=SARIF_RESULT_LIMIT,
    )
    rules: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    run_rows: list[dict[str, Any]] = []
    total_results = 0
    truncated = len(raw_runs) > SARIF_RUN_LIMIT
    for run_index, raw_run in enumerate(raw_runs[:SARIF_RUN_LIMIT]):
        run = _mapping(raw_run)
        tool = _mapping(run.get("tool"))
        driver = _mapping(tool.get("driver"))
        driver_rules = _sequence(driver.get("rules"))
        by_index: dict[int, Mapping[str, Any]] = {}
        by_id: dict[str, Mapping[str, Any]] = {}
        for index, raw_rule in enumerate(driver_rules):
            if not isinstance(raw_rule, Mapping):
                continue
            normalized_rule = _sarif_rule(
                raw_rule,
                run_index=run_index,
                fallback_index=index,
            )
            by_index[index] = normalized_rule
            if normalized_rule["id"]:
                by_id[normalized_rule["id"]] = normalized_rule
            if len(rules) < SARIF_RULE_LIMIT:
                rules.append(normalized_rule)
                truncated = truncated or bool(normalized_rule.get("truncated"))
            else:
                truncated = True
        raw_results = _sequence(run.get("results"))
        total_results += len(raw_results)
        projected_for_run = 0
        for raw_result in raw_results:
            if len(results) >= limit:
                truncated = True
                continue
            result = _mapping(raw_result)
            rule_index = _optional_int(result.get("ruleIndex"))
            rule_id = bounded_text(
                result.get("ruleId")
                or _mapping(result.get("rule")).get("id"),
                256,
            )
            rule = by_index.get(rule_index or -1) or by_id.get(rule_id) or {}
            row, row_truncated = _sarif_result(
                result,
                run_index=run_index,
                rule=rule,
            )
            results.append(row)
            projected_for_run += 1
            truncated = truncated or row_truncated
        run_rows.append(
            {
                "run_index": run_index,
                "tool_name": bounded_text(driver.get("name"), 256),
                "tool_version": bounded_text(driver.get("version"), 128),
                "information_uri": safe_url(driver.get("informationUri")),
                "rule_count": len(driver_rules),
                "result_count": len(raw_results),
                "projected_results": projected_for_run,
            }
        )
    payload = {
        "source": source,
        "version": version,
        "schema_uri": safe_url(document.get("$schema")),
        "run_count": len(raw_runs),
        "projected_run_count": len(run_rows),
        "total_results": total_results,
        "projected_results": len(results),
        "rules": rules,
        "runs": run_rows,
        "results": results,
        "limits": {
            "results": limit,
            "rules": SARIF_RULE_LIMIT,
            "locations_per_result": SARIF_LOCATIONS_LIMIT,
            "code_flow_locations": SARIF_CODE_FLOW_LOCATIONS_LIMIT,
        },
        "truncated": truncated,
    }
    if requested_format == "semgrep":
        payload["analysis_format"] = "semgrep"
        payload["scan_errors"] = semgrep_errors
        payload["truncated"] = truncated or bool(semgrep_errors)
    return {
        "kind": "vuln_sarif_report",
        "status": "ok",
        "summary": (
            f"{requested_format} report contains {len(raw_runs)} run(s) and "
            f"{total_results} result(s); projected {len(results)} result(s)"
        ),
        "payload": payload,
    }


def _osv_records(document: Any) -> list[Any]:
    if isinstance(document, Mapping):
        if isinstance(document.get("vulns"), list):
            return list(document["vulns"])
        if document.get("id"):
            return [document]
    if isinstance(document, list):
        return list(document)
    raise CapabilityArgumentError(
        "OSV input must be an OSV record, a list of records, or a batch with vulns"
    )


def _osv_range(value: Any) -> tuple[dict[str, Any], bool]:
    item = _mapping(value)
    events_raw = _sequence(item.get("events"))
    events: list[dict[str, str]] = []
    for event in events_raw[:OSV_LIST_LIMIT]:
        row: dict[str, str] = {}
        for key in ("introduced", "fixed", "last_affected", "limit"):
            if key in _mapping(event):
                row[key] = bounded_text(_mapping(event).get(key), 256)
        if row:
            events.append(row)
    return {
        "type": bounded_text(item.get("type"), 64),
        "events": events,
    }, len(events_raw) > OSV_LIST_LIMIT


def _osv_affected(value: Any) -> tuple[dict[str, Any], bool]:
    item = _mapping(value)
    package = _mapping(item.get("package"))
    raw_purl = bounded_text(package.get("purl"), 512)
    purl_base, purl_separator, _purl_qualifiers = raw_purl.partition("?")
    if "#" in purl_base:
        purl_base = purl_base.partition("#")[0]
    raw_ranges = _sequence(item.get("ranges"))
    ranges: list[dict[str, Any]] = []
    truncated = len(raw_ranges) > OSV_LIST_LIMIT
    for raw_range in raw_ranges[:OSV_LIST_LIMIT]:
        row, row_truncated = _osv_range(raw_range)
        ranges.append(row)
        truncated = truncated or row_truncated
    raw_versions = _sequence(item.get("versions"))
    versions = [
        redact_evidence_text(version, 128)
        for version in raw_versions[:OSV_VERSION_LIMIT]
    ]
    versions_truncated = len(raw_versions) > OSV_VERSION_LIMIT
    return {
        "package": {
            "ecosystem": bounded_text(package.get("ecosystem"), 128),
            "name": bounded_text(package.get("name"), 512),
            "purl": purl_base,
            "purl_qualifiers_present": bool(purl_separator or "#" in raw_purl),
        },
        "ranges": ranges,
        "versions": versions,
        "versions_truncated": versions_truncated,
    }, truncated or versions_truncated


def _osv_record(value: Any, *, index: int) -> tuple[dict[str, Any] | None, bool, str]:
    if not isinstance(value, Mapping):
        return None, False, f"record {index} is not an OSV object"
    record_id = bounded_text(value.get("id"), 256)
    if not record_id:
        return None, False, f"record {index} is missing id"
    schema_version = bounded_text(value.get("schema_version"), 32)
    if schema_version and not _OSV_SCHEMA.match(schema_version):
        return None, False, f"record {index} has unsupported schema_version"
    raw_affected = _sequence(value.get("affected"))
    affected: list[dict[str, Any]] = []
    truncated = len(raw_affected) > OSV_LIST_LIMIT
    for raw_item in raw_affected[:OSV_LIST_LIMIT]:
        row, row_truncated = _osv_affected(raw_item)
        affected.append(row)
        truncated = truncated or row_truncated
    raw_severity = _sequence(value.get("severity"))
    severity = [
        {
            "type": bounded_text(_mapping(item).get("type"), 128),
            "score": redact_evidence_text(_mapping(item).get("score"), 512),
        }
        for item in raw_severity[:OSV_LIST_LIMIT]
    ]
    raw_references = _sequence(value.get("references"))
    references = [
        {
            "type": bounded_text(_mapping(item).get("type"), 128),
            "url": safe_url(_mapping(item).get("url")),
        }
        for item in raw_references[:OSV_LIST_LIMIT]
    ]
    raw_credits = _sequence(value.get("credits"))
    credits = [
        {
            "name": redact_evidence_text(_mapping(item).get("name"), 256),
            "type": bounded_text(_mapping(item).get("type"), 64),
        }
        for item in raw_credits[:OSV_LIST_LIMIT]
    ]
    aliases, aliases_truncated = _string_list(value.get("aliases"))
    related, related_truncated = _string_list(value.get("related"))
    truncated = truncated or any(
        (
            aliases_truncated,
            related_truncated,
            len(raw_severity) > OSV_LIST_LIMIT,
            len(raw_references) > OSV_LIST_LIMIT,
            len(raw_credits) > OSV_LIST_LIMIT,
        )
    )
    row = {
        "id": record_id,
        "schema_version": schema_version,
        "aliases": aliases,
        "related": related,
        "summary": redact_evidence_text(value.get("summary"), 1024),
        "details": redact_evidence_text(value.get("details"), 4096),
        "published": bounded_text(value.get("published"), 64),
        "modified": bounded_text(value.get("modified"), 64),
        "withdrawn": bounded_text(value.get("withdrawn"), 64),
        "severity": severity,
        "affected": affected,
        "references": references,
        "credits": credits,
        "database_specific": redact_evidence_value(
            _mapping(value.get("database_specific")),
            max_items=32,
            max_text=512,
        ),
        "truncated": truncated,
    }
    return row, truncated, ""


def inspect_osv(arguments: Mapping[str, Any], workspace: Path) -> Mapping[str, Any]:
    text, source = load_utf_text_input(
        arguments,
        workspace,
        max_bytes=OSV_TEXT_LIMIT,
        label="OSV input",
    )
    raw_records = _osv_records(parse_json_document(text, "OSV input"))
    limit = bounded_int(
        arguments,
        "limit",
        default=200,
        minimum=1,
        maximum=OSV_RECORD_LIMIT,
    )
    records: list[dict[str, Any]] = []
    issues: list[str] = []
    truncated = False
    for index, raw_record in enumerate(raw_records):
        if len(records) >= limit:
            truncated = True
            continue
        row, row_truncated, issue = _osv_record(raw_record, index=index)
        if issue:
            if len(issues) < OSV_ISSUE_LIMIT:
                issues.append(issue)
            else:
                truncated = True
            continue
        assert row is not None
        records.append(row)
        truncated = truncated or row_truncated
    schema_version = next(
        (item["schema_version"] for item in records if item["schema_version"]),
        "",
    )
    payload = {
        "source": source,
        "schema_version": schema_version,
        "record_count": len(raw_records),
        "projected_records": len(records),
        "records": records,
        "issues": issues,
        "limits": {
            "records": limit,
            "affected_per_record": OSV_LIST_LIMIT,
            "versions_per_affected": OSV_VERSION_LIMIT,
        },
        "truncated": truncated,
    }
    return {
        "kind": "supply_chain_osv_records",
        "status": "ok",
        "summary": (
            f"OSV input contains {len(raw_records)} record(s); projected "
            f"{len(records)} record(s) with {len(issues)} issue(s)"
        ),
        "payload": payload,
    }


def build_sarif_osv_pack(workspace: Path) -> CapabilityPack:
    def sarif_handler(arguments, task, provider):
        del task, provider
        return inspect_sarif(arguments, workspace)

    def osv_handler(arguments, task, provider):
        del task, provider
        return inspect_osv(arguments, workspace)

    return CapabilityPack(
        CapabilityPackDefinition(
            pack_id="vuln-reports",
            domains=("vulnerability_discovery", "supply_chain", "sarif", "osv", "scanner"),
            description="Bounded SARIF and OSV result normalization without automatic vulnerability verdicts.",
            capabilities=(
                descriptor(
                    "vuln.sarif.inspect",
                    ("vulnerability_discovery", "whitebox", "sarif", "scanner", "code-analysis"),
                    "Parse SARIF 2.1.0 or Semgrep JSON findings, rules, locations and fingerprints into bounded redacted observations without creating vulnerability verdicts.",
                    input_schema={
                        "path": {"type": "string", "required": False},
                        "data": {"type": "string", "required": False},
                        "format": {
                            "type": "string",
                            "required": False,
                            "enum": ["auto", "sarif", "semgrep"],
                        },
                        "limit": {
                            "type": "integer",
                            "required": False,
                            "minimum": 1,
                            "maximum": SARIF_RESULT_LIMIT,
                        },
                    },
                ),
                descriptor(
                    "supply_chain.osv.inspect",
                    ("supply_chain", "dependency", "osv", "vulnerability_discovery"),
                    "Parse OSV records, aliases, affected package ranges/versions, severity and references into bounded redacted observations.",
                    input_schema={
                        "path": {"type": "string", "required": False},
                        "data": {"type": "string", "required": False},
                        "limit": {
                            "type": "integer",
                            "required": False,
                            "minimum": 1,
                            "maximum": OSV_RECORD_LIMIT,
                        },
                    },
                ),
            ),
        ),
        {},
        capability_handlers={
            "vuln.sarif.inspect": {
                CapabilityProviderKind.PYTHON_RUNTIME: sarif_handler,
            },
            "supply_chain.osv.inspect": {
                CapabilityProviderKind.PYTHON_RUNTIME: osv_handler,
            },
        },
    )
