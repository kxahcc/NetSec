#!/usr/bin/env python3
"""Metric-driven acceptance scorecard for one security-agent engagement.

The scorecard deliberately separates four questions that a single "run
completed" bit cannot answer:

* did the Agent execute a valid, single-owned target session;
* did it discover and exercise the attack surface;
* did its evidence and decisions survive the Judge/report chain; and
* was the work economically and operationally healthy.

It reads the same API projections the operator sees.  It does not infer a
finding from prose and it never changes state.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any, Mapping

_ROOT = Path(__file__).resolve().parents[1]
_CONTRACTS = _ROOT / "packages" / "contracts"
_AGENT_FRAMEWORK = _ROOT / "services" / "agent-framework"
if str(_CONTRACTS) not in sys.path:
    sys.path.insert(0, str(_CONTRACTS))
if str(_AGENT_FRAMEWORK) not in sys.path:
    sys.path.insert(0, str(_AGENT_FRAMEWORK))
if str(_ROOT / "tests" / "fixtures") not in sys.path:
    sys.path.insert(0, str(_ROOT / "tests" / "fixtures"))

from netsec_legacy_v2_runtime.host_target_loop import (  # noqa: E402
    HostTargetLoopState,
    coverage_resolution_reading,
    settlement_reading,
)
from netsec_agent_framework.domain_ledger import (  # noqa: E402
    build_canonical_domain_ledger,
)


SCORECARD_SCHEMA = "netsec.agent_acceptance_scorecard/2"

DIMENSIONS: dict[str, str] = {
    "A": "授权、Scope 与输入契约",
    "B": "Recon、资产与阶段交接",
    "C": "Host 执行与会话完整性",
    "D": "假设与模型决策",
    "E": "工具、技能、知识与 MCP",
    "F": "证据完整性与归因",
    "G": "Judge、账本与结算",
    "H": "覆盖与业务结果",
    "I": "报告质量与生命周期",
    "J": "上下文、缓存、成本与效率",
    "K": "前端、恢复与运行时可运维性",
}

PROFILES: dict[str, dict[str, float | int]] = {
    "generic": {
        "min_confirmed_findings": 1,
        "min_confirmed_classes": 1,
        "min_input_coverage": 0.80,
        "min_risk_relevant_input_resolution": 0.95,
        "min_endpoint_coverage": 0.80,
        "min_cache_hit": 0.90,
        "max_uncached_tokens_per_confirmed_finding": 250_000,
        "max_prompt_tokens_median": 48_000,
        "max_context_growth": 2.5,
        "max_compactions": 8,
        "max_host_turns": 60,
        "max_host_model_calls": 65,
        "max_duplicate_call_ratio": 0.10,
    },
    "dvwa": {
        # R170 demonstrated why accepted verdicts must not be used as the
        # finding floor: 21 accepted verdicts legitimately projected to 20
        # canonical findings through merged aliases. The release capability
        # baseline is the single source of truth for this value, while the
        # static value remains a safe fallback for an incomplete checkout.
        "min_confirmed_findings": 20,
        "min_confirmed_classes": 8,
        "min_input_coverage": 0.85,
        "min_risk_relevant_input_resolution": 0.95,
        "min_endpoint_coverage": 0.85,
        "min_cache_hit": 0.90,
        "max_uncached_tokens_per_confirmed_finding": 250_000,
        "max_prompt_tokens_median": 48_000,
        "max_context_growth": 2.5,
        "max_compactions": 8,
        "max_host_turns": 40,
        "max_host_model_calls": 45,
        "max_duplicate_call_ratio": 0.10,
    },
}


def _profile_thresholds(profile: str) -> dict[str, float | int]:
    """Return one profile's thresholds with release-owned floors applied."""

    thresholds = dict(PROFILES[profile])
    if profile != "dvwa":
        return thresholds
    baseline_path = _ROOT / "docs" / "gates" / "release-capability-baseline.json"
    try:
        baseline = json.loads(baseline_path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, TypeError):
        return thresholds
    policy = baseline.get("policy") if isinstance(baseline, Mapping) else {}
    if not isinstance(policy, Mapping):
        return thresholds
    floor = policy.get("confirmed_findings_floor")
    if isinstance(floor, int | float) and not isinstance(floor, bool) and floor >= 0:
        thresholds["min_confirmed_findings"] = int(floor)
    return thresholds

REQUIRED_FINDING_FIELDS = (
    "title",
    "category",
    "risk_level",
    "description",
    "impact",
    "poc",
    "remediation",
)


def _flatten(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    return [dict(item) for item in value if isinstance(item, Mapping)]


def _section_items(report: Mapping[str, Any], section_id: str) -> list[dict[str, Any]]:
    for section in report.get("sections") or ():
        if isinstance(section, Mapping) and str(section.get("section_id") or "") == section_id:
            return _flatten(section.get("items"))
    return []


def _as_mapping(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, Mapping) else {}


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _as_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _json_mapping(value: Any) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    if not isinstance(value, str) or not value.strip():
        return {}
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        return {}
    return dict(parsed) if isinstance(parsed, Mapping) else {}


def _keyed_int_metric(value: Any) -> dict[str, int]:
    """Parse either JSON or the collector's compact ``key=count, key=count`` form."""

    parsed = _json_mapping(value)
    if parsed:
        return {str(key): _as_int(item) for key, item in parsed.items()}
    result: dict[str, int] = {}
    if not isinstance(value, str):
        return result
    for part in value.split(","):
        key, separator, raw = part.partition("=")
        if separator and key.strip():
            result[key.strip()] = _as_int(raw.strip())
    return result


def _ratio(numerator: Any, denominator: Any) -> float:
    top = _as_float(numerator)
    bottom = _as_float(denominator)
    return top / bottom if bottom else 0.0


def _confirmed_findings(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    findings = [
        row
        for row in _section_items(report, "vulnerability_findings")
        if bool(row.get("verified"))
        or str(row.get("status") or "").strip().lower() in {"accepted", "confirmed"}
    ]
    markdown_cvss = _markdown_confirmed_cvss(report.get("markdown"))
    enriched: list[dict[str, Any]] = []
    for index, row in enumerate(findings):
        item = dict(row)
        if item.get("cvss_score") is None and not item.get("cvss_vector"):
            if index < len(markdown_cvss):
                item["cvss_score"], item["cvss_vector"] = markdown_cvss[index]
        enriched.append(item)
    return enriched


def _markdown_confirmed_cvss(value: Any) -> list[tuple[float, str]]:
    """Read the writer's confirmed CVSS entries in report order."""

    markdown = str(value or "")
    section = re.search(
        r"(?ims)^##\s*(?:漏洞发现|Vulnerability Findings)\s*$"
        r"(.*?)(?=^##\s+|\Z)",
        markdown,
    )
    if section is None:
        return []
    body = section.group(1)
    candidate = re.search(
        r"(?im)^###\s*(?:候选发现与观察|Candidate Findings)",
        body,
    )
    if candidate is not None:
        body = body[: candidate.start()]
    rows: list[tuple[float, str]] = []
    for match in re.finditer(
        r"(?im)^\s*-\s*\*\*CVSS 3\.1\*\*[：:]\s*"
        r"(\d+(?:\.\d+)?)\s*[（(]\s*`?(CVSS:3\.1/[^`()）\n]+)",
        body,
    ):
        rows.append((float(match.group(1)), match.group(2).strip()))
    return rows


def _finding_field_completeness(
    findings: list[dict[str, Any]],
    fields: tuple[str, ...],
) -> dict[str, float]:
    result: dict[str, float] = {}
    for field in fields:
        good = 0
        for row in findings:
            value = row.get(field)
            text = str(value or "").strip()
            if field == "category":
                label = str(row.get("category_label") or "").strip()
                good += int(
                    bool(text)
                    and text not in {"未分类", "unclassified", "unknown"}
                    and label not in {"未分类", "Unclassified", "unknown"}
                )
            elif field == "risk_level":
                good += int(bool(text) and text not in {"unstated", "unknown"})
            else:
                good += int(bool(text))
        result[field] = good / len(findings) if findings else 0.0
    return result


def _service_findings(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    return _section_items(report, "vulnerability_findings")


def _model_decision_counts(metrics: Mapping[str, Any]) -> tuple[int, int]:
    parsed = _json_mapping(metrics.get("model_route_decision_points"))
    model = platform = 0
    for value in parsed.values():
        row = value if isinstance(value, Mapping) else {}
        model += _as_int(row.get("model"))
        platform += _as_int(row.get("platform"))
    return model, platform


def _event_tool_stats(events: list[dict[str, Any]]) -> dict[str, Any]:
    calls = 0
    invalid_arguments = 0
    failures = 0
    unknown_identity_calls = 0
    reused_result_calls = 0
    intentional_refresh_calls = 0
    fingerprints: Counter[tuple[str, str]] = Counter()
    seen_call_ids: set[str] = set()
    ignored_duplicate_tools = {
        "resource_read",
        "tool_search",
        "tool_detail",
        "knowledge_search",
        "prompt_get",
    }
    for event in events:
        event_type = str(event.get("event_type") or "")
        payload = _as_mapping(event.get("payload"))
        rows: list[Mapping[str, Any]] = []
        if event_type == "host.tool_batch.completed":
            rows = [
                row for row in payload.get("recent_results") or () if isinstance(row, Mapping)
            ]
        elif event_type == "agent_runtime.tool_call_completed":
            metadata = _as_mapping(payload.get("metadata"))
            rows = [
                {
                    **_as_mapping(payload),
                    "request_arguments": _as_mapping(metadata.get("arguments_preview")),
                }
            ]
        for row in rows:
            if not isinstance(row, Mapping):
                continue
            call_id = str(row.get("call_id") or row.get("tool_call_id") or "").strip()
            if call_id and call_id in seen_call_ids:
                continue
            if call_id:
                seen_call_ids.add(call_id)
            calls += 1
            status = str(row.get("status") or "").strip().lower()
            tool_id = str(row.get("tool_id") or "").strip()
            observation_control = _as_mapping(row.get("observation_control"))
            if status == "invalid_arguments":
                invalid_arguments += 1
            if status in {"failed", "error"}:
                failures += 1
            if tool_id and tool_id not in ignored_duplicate_tools:
                if status == "reused_prior_result" or bool(
                    observation_control.get("reused_prior_result")
                ):
                    reused_result_calls += 1
                    continue
                if bool(observation_control.get("fresh_observation")) or (
                    str(observation_control.get("reuse_policy") or "").strip().lower()
                    == "refresh"
                ):
                    intentional_refresh_calls += 1
                    continue
                identity = str(row.get("argument_fingerprint") or "").strip()
                if not identity:
                    arguments = _json_mapping(
                        row.get("request_arguments")
                        or row.get("request_arguments_preview")
                        or row.get("arguments_preview")
                    )
                    if isinstance(arguments, Mapping) and arguments:
                        identity = json.dumps(
                            dict(arguments),
                            ensure_ascii=False,
                            sort_keys=True,
                            separators=(",", ":"),
                            default=str,
                        )
                if not identity:
                    unknown_identity_calls += 1
                    continue
                fingerprints[(tool_id, identity)] += 1
    duplicate_calls = sum(max(0, count - 1) for count in fingerprints.values())
    identified_calls = sum(fingerprints.values())
    return {
        "calls": calls,
        "invalid_arguments": invalid_arguments,
        "failures": failures,
        "duplicate_calls": duplicate_calls,
        "identified_calls": identified_calls,
        "unknown_identity_calls": unknown_identity_calls,
        "reused_result_calls": reused_result_calls,
        "intentional_refresh_calls": intentional_refresh_calls,
        "duplicate_ratio": _ratio(duplicate_calls, identified_calls),
    }


def _runtime_model_usage(events: list[dict[str, Any]]) -> tuple[int, int]:
    """Prompt and cached prompt tokens for run model calls.

    Report generation is a post-run hook.  Its calls are recorded in the same
    engagement stream and must not change the historical run's cache reading
    whenever the report is regenerated.
    """

    prompt_total = 0
    cached_total = 0
    for event in events:
        if str(event.get("event_type") or "") != "agent_runtime.model_call_completed":
            continue
        payload = _as_mapping(event.get("payload"))
        if (
            str(payload.get("route") or "").strip().lower() == "control_plane_hook"
            or str(payload.get("worker_kind") or "").strip().lower() == "report_writer"
            or str(payload.get("agent_role") or "").strip().lower() == "report_writer"
        ):
            continue
        usage = _as_mapping(payload.get("usage"))
        prompt_total += _as_int(usage.get("prompt_tokens"))
        cached_total += _as_int(
            usage.get("cached_prompt_tokens")
            or usage.get("prompt_cache_hit_tokens")
        )
    return prompt_total, cached_total


def _host_state_for_reading(state: Mapping[str, Any]) -> HostTargetLoopState:
    return HostTargetLoopState.model_validate(
        {
            **dict(state),
            "engagement_id": str(state.get("engagement_id") or "scorecard"),
            "host_run_id": str(state.get("host_run_id") or "scorecard-host"),
            "target": str(state.get("target") or "http://scorecard.invalid/"),
        }
    )


def _canonical_scorecard_readings(
    state: HostTargetLoopState,
) -> tuple[dict[str, int | float], list[dict[str, Any]]]:
    """Project result metrics from the same canonical ledger as Host/UI/report."""

    ledger = build_canonical_domain_ledger(state)
    statuses = [
        str(row.status or "proposed").strip().lower()
        for row in ledger.mechanism_hypotheses
    ]
    accepted = sum(status == "accepted" for status in statuses)
    refuted = sum(status == "refuted" for status in statuses)
    metrics: dict[str, int | float] = {
        "hypothesis_count": len(statuses),
        "open_hypothesis_count": sum(
            status
            not in {"accepted", "refuted", "inconclusive", "not_attempted"}
            for status in statuses
        ),
        "accepted_hypothesis_count": accepted,
        "refuted_hypothesis_count": refuted,
        "hypotheses_never_tested_count": sum(
            status in {"proposed", "hypothesis", "not_attempted"}
            for status in statuses
        ),
        "hypotheses_closed_ratio": (
            round((accepted + refuted) / len(statuses), 4)
            if statuses
            else 0.0
        ),
        "canonical_finding_count": len(ledger.findings),
    }
    findings: list[dict[str, Any]] = []
    for finding in ledger.findings:
        cvss = str(finding.cvss or "").strip()
        cvss_score: float | None = None
        cvss_vector = cvss if cvss.upper().startswith("CVSS:") else ""
        if not cvss_vector and cvss:
            try:
                cvss_score = float(cvss.split()[0])
            except (IndexError, ValueError):
                cvss_score = None
        findings.append(
            {
                "title": finding.title,
                "category": finding.claim_class,
                "category_label": finding.claim_class,
                "risk_level": finding.risk_level,
                "description": finding.description,
                "impact": finding.impact,
                "poc": finding.poc,
                "remediation": finding.remediation,
                "cvss_score": cvss_score,
                "cvss_vector": cvss_vector,
                "evidence_refs": list(finding.evidence_refs),
            }
        )
    return metrics, findings


def _compaction_count(state: Mapping[str, Any]) -> int:
    return sum(
        1
        for row in state.get("context_metrics") or ()
        if isinstance(row, Mapping) and row.get("kind") == "transcript_compaction"
    )


def _host_memory_readings(state: Mapping[str, Any]) -> dict[str, Any]:
    """Return bounded Host memory-maintenance samples from typed state."""

    final_sample: Mapping[str, Any] = {}
    periodic: list[Mapping[str, Any]] = []
    for row in state.get("context_metrics") or ():
        if not isinstance(row, Mapping) or row.get("kind") != "host_process_memory":
            continue
        final_sample = row
        periodic = [
            sample
            for sample in row.get("periodic_samples") or ()
            if isinstance(sample, Mapping)
        ]
    first_rss = _as_int(periodic[0].get("rss_before_bytes")) if periodic else 0
    final_rss = _as_int(final_sample.get("final_rss_bytes"))
    return {
        "sample_available": bool(final_sample),
        "periodic_sample_count": len(periodic),
        "first_rss_bytes": first_rss,
        "final_rss_bytes": final_rss,
        "final_peak_rss_bytes": _as_int(
            final_sample.get("final_peak_rss_bytes")
        ),
        "rss_growth_bytes": max(0, final_rss - first_rss)
        if first_rss and final_rss
        else 0,
        "malloc_trimmed": bool(final_sample.get("malloc_trimmed")),
    }


_NON_CLAIM_APPLICABILITY_CLASSES = frozenset(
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
_TERMINAL_OBLIGATION_STATUSES = frozenset(
    {"accepted", "refuted", "inconclusive", "not_attempted"}
)


def _canonical_endpoint(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        parsed = urllib.parse.urlparse(text)
    except ValueError:
        return ""
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        return text.rstrip("/").casefold()
    path = parsed.path.rstrip("/") or "/"
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{path}".casefold()


def _risk_relevant_input_resolution(state: Mapping[str, Any]) -> dict[str, Any]:
    """Model-declared input/class pairs that reached a verdict or justified narrowing.

    H01 historically required a payload on every discovered parameter, which
    rewarded a class × input Cartesian product.  This reading instead uses the
    model's applicability records as the denominator: every class it kept on a
    unit needs a terminal obligation for the same surface, or an explicit
    narrowing backed by recorded observations.  Raw payload exercise remains a
    separate non-blocking reading so untested inputs are still visible.
    """

    # API projections may omit identity fields when a caller is testing a
    # partial state.  They are irrelevant to coverage resolution; supply
    # stable placeholders rather than reimplementing the canonical algorithm.
    loop_state = _host_state_for_reading(state)
    reading = coverage_resolution_reading(loop_state)
    unresolved = [
        {
            "endpoint": str((row.get("unit") or {}).get("endpoint") or ""),
            "method": str((row.get("unit") or {}).get("method") or ""),
            "name": str((row.get("unit") or {}).get("name") or ""),
            "class": str(row.get("class") or ""),
        }
        for row in reading["unresolved"]
        if isinstance(row, Mapping)
    ]
    return {
        "total_count": int(reading["total_count"]),
        "resolved_count": int(reading["resolved_count"]),
        "unresolved_count": int(reading["unresolved_count"]),
        "ratio": float(reading["ratio"]),
        "unresolved": unresolved[:16],
    }


def _latest_host_run(host_runs: list[dict[str, Any]]) -> dict[str, Any]:
    if not host_runs:
        return {}
    return sorted(
        host_runs,
        key=lambda row: (
            str(row.get("completed_at") or ""),
            str(row.get("updated_at") or ""),
            str(row.get("run_id") or ""),
        ),
    )[-1]


def _acceptance_provenance(
    health: Mapping[str, Any],
    model_provider_payload: Mapping[str, Any] | None,
    host_state: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Freeze the code/model identity used to produce an acceptance reading."""

    state_payload = _as_mapping(host_state)
    state = _as_mapping(state_payload.get("state")) or state_payload
    budget = _as_mapping(state.get("budget"))
    run_build = _as_mapping(budget.get("runtime_build"))
    control_plane_build = _as_mapping(health.get("build"))
    build = run_build or control_plane_build
    provider_payload = _as_mapping(model_provider_payload)
    provider = _as_mapping(provider_payload.get("model_provider"))
    roles = _flatten(
        provider_payload.get("role_profiles")
        if isinstance(provider_payload, Mapping)
        else ()
    )
    host_role = next(
        (row for row in roles if str(row.get("role") or "") == "host_pentest"),
        {},
    )
    run_model = _as_mapping(budget.get("runtime_model"))
    primary_run_model = _as_mapping(run_model.get("primary"))
    judge_run_model = _as_mapping(run_model.get("judge"))
    return {
        "schema_version": "netsec.agent_acceptance_provenance/1",
        "health_schema_version": str(health.get("schema_version") or ""),
        "build": {
            "schema_version": str(build.get("schema_version") or ""),
            "commit": str(build.get("commit") or ""),
            "checkout_head": str(build.get("checkout_head") or ""),
            "build_revision": str(
                build.get("build_revision") or health.get("build_revision") or ""
            ),
            "started_at": str(build.get("started_at") or ""),
            "dirty": build.get("dirty"),
            "dirty_file_count": _as_int(build.get("dirty_file_count")),
            "worktree_status_sha256": str(
                build.get("worktree_status_sha256") or ""
            ),
            "package_sha256": str(build.get("package_sha256") or ""),
            "source": str(build.get("source") or ""),
        },
        "control_plane_build": {
            "commit": str(control_plane_build.get("commit") or ""),
            "checkout_head": str(control_plane_build.get("checkout_head") or ""),
            "dirty": control_plane_build.get("dirty"),
            "dirty_file_count": _as_int(
                control_plane_build.get("dirty_file_count")
            ),
            "source": str(control_plane_build.get("source") or ""),
        },
        "run_bound_to_host_state": bool(
            host_state is None or run_build
        ),
        "run_build_matches_control_plane": bool(
            not run_build
            or not control_plane_build.get("commit")
            or str(run_build.get("commit") or "")
            == str(control_plane_build.get("commit") or "")
        ),
        "model": {
            "provider": str(
                primary_run_model.get("provider") or provider.get("provider") or ""
            ),
            "backend": str(
                primary_run_model.get("backend") or provider.get("backend") or ""
            ),
            "model": str(
                primary_run_model.get("model") or provider.get("model") or ""
            ),
            "judge": judge_run_model,
            "host_role": {
                key: host_role.get(key)
                for key in (
                    "role",
                    "provider",
                    "backend",
                    "model",
                    "context_window_tokens",
                    "max_context_tokens",
                    "max_output_tokens",
                    "per_run_token_budget",
                    "max_tool_calls",
                )
            },
        },
    }


def evaluate_scorecard(
    report: Mapping[str, Any],
    *,
    host_runs: list[dict[str, Any]],
    host_state: Mapping[str, Any],
    events: list[dict[str, Any]],
    runtime: Mapping[str, Any] | None = None,
    provenance: Mapping[str, Any] | None = None,
    profile: str = "generic",
    latencies_ms: Mapping[str, float] | None = None,
) -> dict[str, Any]:
    """Evaluate one immutable-ish snapshot and return a machine-readable scorecard."""

    if profile not in PROFILES:
        raise ValueError(f"unknown profile {profile!r}")
    thresholds = _profile_thresholds(profile)
    metrics = _as_mapping(report.get("metrics"))
    state = _as_mapping(host_state.get("state") or host_state)
    runtime_payload = _as_mapping(runtime)
    provenance_payload = _as_mapping(provenance)
    runtime_metrics = _as_mapping(runtime_payload.get("metrics"))
    canonical_loop_state = _host_state_for_reading(state)
    canonical_metrics, canonical_findings = _canonical_scorecard_readings(
        canonical_loop_state
    )
    if canonical_metrics.get("hypothesis_count"):
        metrics = {**metrics, **canonical_metrics}
    findings = _confirmed_findings(report)
    if canonical_findings:
        # Frozen report snapshots remain immutable. Acceptance and operator
        # metrics still follow the live canonical ledger so deduplication,
        # class aliases and later Judge settlements are not shown as old truth.
        findings = canonical_findings
    all_findings = _service_findings(report)
    field_ratios = _finding_field_completeness(findings, REQUIRED_FINDING_FIELDS)
    cvss_ratio = _ratio(
        sum(1 for row in findings if row.get("cvss_score") is not None or row.get("cvss_vector")),
        len(findings),
    )
    latest_host = _latest_host_run(host_runs)
    host_status = str(latest_host.get("status") or "")
    host_terminal = str(state.get("terminal_status") or "")
    tool_stats = _event_tool_stats(events)
    memory_readings = _host_memory_readings(state)
    input_ratio = _ratio(metrics.get("input_tested_count"), metrics.get("input_discovered_count"))
    endpoint_ratio = _ratio(metrics.get("endpoint_probed_count"), metrics.get("endpoint_discovered_count"))
    canonical_settlement = settlement_reading(canonical_loop_state)
    canonical_coverage = _as_mapping(
        canonical_settlement.get("canonical_coverage")
    )
    canonical_endpoint_count = _as_int(
        canonical_coverage.get("endpoint_discovered_count")
    )
    if canonical_endpoint_count:
        endpoint_ratio = _ratio(
            canonical_coverage.get("endpoint_visited_count"),
            canonical_endpoint_count,
        )
    risk_resolution = canonical_settlement["coverage_resolution"]
    canonical_unreviewed_count = len(
        canonical_settlement["unreviewed_applicability_units"]
    )
    canonical_unvisited_count = len(
        canonical_settlement["unvisited_surface_endpoints"]
    )
    runtime_prompt_tokens, runtime_cached_prompt_tokens = _runtime_model_usage(events)
    cache_hit = (
        _ratio(runtime_cached_prompt_tokens, runtime_prompt_tokens)
        if runtime_prompt_tokens
        else _ratio(metrics.get("cached_prompt_tokens"), metrics.get("prompt_tokens"))
    )
    uncached_tokens = _as_int(metrics.get("uncached_llm_tokens"))
    if not uncached_tokens:
        uncached_tokens = (
            _as_int(metrics.get("uncached_prompt_tokens"))
            + _as_int(metrics.get("completion_tokens"))
        )
    uncached_per_finding = (
        round(uncached_tokens / len(findings), 1) if findings else float(uncached_tokens)
    )
    model_decisions, platform_decisions = _model_decision_counts(metrics)
    summary = (_section_items(report, "summary") or [{}])[0]
    stage1_complete = bool(summary.get("stage1_asm_completed"))
    stage2_started = bool(summary.get("stage2_host_started"))
    confirmed_classes = len(
        {
            str(row.get("category") or "").strip().lower()
            for row in findings
            if str(row.get("category") or "").strip()
            and str(row.get("category") or "").strip() not in {"unclassified", "unknown"}
        }
    )
    rules: list[dict[str, Any]] = []

    def add(
        rule_id: str,
        dimension: str,
        title: str,
        actual: Any,
        target: Any,
        status: str,
        blocking: bool,
        diagnosis: str,
    ) -> None:
        rules.append(
            {
                "id": rule_id,
                "dimension": dimension,
                "title": title,
                "actual": actual,
                "target": target,
                "status": status,
                "blocking": blocking,
                "diagnosis": diagnosis,
            }
        )

    def minimum(
        rule_id: str,
        dimension: str,
        title: str,
        actual: Any,
        target: float,
        *,
        blocking: bool = True,
        diagnosis: str = "",
        precision: int = 3,
    ) -> None:
        value = _as_float(actual)
        status = "PASS" if value >= target else "FAIL" if blocking else "WARN"
        add(
            rule_id,
            dimension,
            title,
            round(value, precision),
            target,
            status,
            blocking,
            diagnosis if value < target else "",
        )

    def maximum(
        rule_id: str,
        dimension: str,
        title: str,
        actual: Any,
        target: float,
        *,
        blocking: bool = True,
        diagnosis: str = "",
        precision: int = 3,
    ) -> None:
        value = _as_float(actual)
        status = "PASS" if value <= target else "FAIL" if blocking else "WARN"
        add(
            rule_id,
            dimension,
            title,
            round(value, precision),
            f"<={target}",
            status,
            blocking,
            diagnosis if value > target else "",
        )

    def exact_zero(
        rule_id: str,
        dimension: str,
        title: str,
        actual: Any,
        *,
        blocking: bool = True,
        diagnosis: str = "",
    ) -> None:
        value = _as_int(actual)
        add(
            rule_id,
            dimension,
            title,
            value,
            0,
            "PASS" if value == 0 else "FAIL" if blocking else "WARN",
            blocking,
            diagnosis if value else "",
        )

    exact_zero("A01", "A", "报告不是部分快照", report.get("is_partial"), diagnosis="报告仍标记为 partial")
    add(
        "A02",
        "A",
        "报告源仍是当前账本",
        bool(report.get("is_source_current")),
        True,
        "PASS" if bool(report.get("is_source_current")) else "FAIL",
        True,
        "" if report.get("is_source_current") else "报告生成后账本继续变化",
    )
    add(
        "A03",
        "A",
        "Host scope snapshot 存在",
        bool(state.get("scope_snapshot_id")),
        "non-empty",
        "PASS" if state.get("scope_snapshot_id") else "FAIL",
        True,
        "" if state.get("scope_snapshot_id") else "Host state 没有绑定不可变 scope snapshot",
    )
    if provenance_payload:
        build = _as_mapping(provenance_payload.get("build"))
        model = _as_mapping(provenance_payload.get("model"))
        commit = str(build.get("commit") or "")
        dirty = build.get("dirty")
        provider_name = str(model.get("provider") or "")
        model_name = str(model.get("model") or "")
        reproducible = bool(commit and dirty is False and provider_name and model_name)
        reproducible = bool(
            reproducible
            and provenance_payload.get("run_bound_to_host_state", True)
            and provenance_payload.get("run_build_matches_control_plane", True)
        )
        add(
            "A04",
            "A",
            "代码与模型身份可复现",
            {
                "commit": commit,
                "dirty": dirty,
                "provider": provider_name,
                "model": model_name,
                "run_bound": provenance_payload.get(
                    "run_bound_to_host_state", True
                ),
                "matches_service": provenance_payload.get(
                    "run_build_matches_control_plane", True
                ),
            },
            {
                "commit": "non-empty",
                "dirty": False,
                "provider": "non-empty",
                "model": "non-empty",
                "run_bound": True,
                "matches_service": True,
            },
            "PASS" if reproducible else "FAIL",
            True,
            ""
            if reproducible
            else "验收快照没有绑定干净 commit 与实际模型路由，无法复现该 run",
        )
    exact_zero(
        "B01",
        "B",
        "已批准资产全部完成 Recon",
        metrics.get("approved_unassessed_asset_count"),
        diagnosis="存在已批准但未测绘的资产",
    )
    add(
        "B02",
        "B",
        "Recon 完成并进入 Host",
        {"stage1": stage1_complete, "stage2": stage2_started},
        {"stage1": True, "stage2": True},
        "PASS" if stage1_complete and stage2_started else "FAIL",
        True,
        "" if stage1_complete and stage2_started else "两阶段交接事实不完整",
    )
    add(
        "C01",
        "C",
        "存在 Host run",
        len(host_runs),
        ">=1",
        "PASS" if host_runs else "FAIL",
        True,
        "" if host_runs else "没有 Host run",
    )
    add(
        "C02",
        "C",
        "最新 Host run succeeded",
        host_status or "missing",
        "succeeded",
        "PASS" if host_status == "succeeded" else "FAIL",
        True,
        "" if host_status == "succeeded" else "Host run 非成功终态",
    )
    add(
        "C03",
        "C",
        "Host target loop finished",
        host_terminal or "missing",
        "finished",
        "PASS" if host_terminal == "finished" else "FAIL",
        True,
        "" if host_terminal == "finished" else "target loop 未正常收尾",
    )
    exact_zero(
        "C04",
        "C",
        "运行结束后无活动任务",
        runtime_metrics.get("active_task_count"),
        diagnosis="终态 run 后仍有活动任务",
    )
    exact_zero(
        "C05",
        "C",
        "运行结束后无活动租约",
        runtime_metrics.get("active_lease_count"),
        diagnosis="终态 run 后仍有租约",
    )
    if "report_pending" in runtime_metrics:
        exact_zero(
            "C07",
            "C",
            "Report Writer 已完成",
            runtime_metrics.get("report_pending"),
            diagnosis="报告仍在生成或等待重试，不能读取旧报告作为本次终态",
        )
    if "report_writer_blocked_count" in runtime_metrics:
        exact_zero(
            "C08",
            "C",
            "Report Writer 无阻塞任务",
            runtime_metrics.get("report_writer_blocked_count"),
            diagnosis="Report Writer 处于 deferred/blocked，报告链未闭环",
        )
    completion_ready = bool(metrics.get("workspace_completion_ready"))
    state_budget = _as_mapping(state.get("budget"))
    truthful_partial = bool(
        state_budget.get("settlement_model_partial_finish")
        or state_budget.get("settlement_contract_repair_partial_finish")
    )
    report_partial = bool(report.get("is_partial"))
    completion_consistent = bool(
        host_status == "succeeded"
        and (completion_ready or (truthful_partial and report_partial))
    )
    add(
        "C06",
        "C",
        "Host 成功终态与覆盖完成/真实 partial 读数一致",
        {
            "host_status": host_status or "missing",
            "workspace_completion_ready": completion_ready,
            "workspace_completion_blocker_count": _as_int(
                metrics.get("workspace_completion_blocker_count")
            ),
            "truthful_partial": truthful_partial,
            "report_partial": report_partial,
        },
        {"host_status": "succeeded", "completion_consistent": True},
        "PASS" if completion_consistent else "FAIL",
        True,
        ""
        if completion_consistent
        else "Host 成功终态既未完成覆盖，也没有一致的 truthful partial 报告",
    )
    add(
        "D01",
        "D",
        "decide 阶段由模型提案",
        {"model": model_decisions, "platform": platform_decisions},
        {"model": ">0", "platform": 0},
        "PASS" if model_decisions > 0 and platform_decisions == 0 else "FAIL",
        True,
        "" if model_decisions > 0 and platform_decisions == 0 else "decide 仍有平台代替模型的提案",
    )
    minimum(
        "D02",
        "D",
        "假设闭合率",
        metrics.get("hypotheses_closed_ratio"),
        0.80,
        diagnosis="仍有假设未完成验证",
    )
    exact_zero(
        "D03",
        "D",
        "从未测试的假设",
        metrics.get("hypotheses_never_tested_count"),
        blocking=False,
        diagnosis="存在提出后从未测试的假设",
    )
    if _as_int(metrics.get("tool_discovery_search_count")):
        discovery_conversion = metrics.get("tool_discovery_search_yield_ratio")
        if discovery_conversion is None:
            discovery_conversion = metrics.get("tool_discovery_conversion_ratio")
        if discovery_conversion is None:
            discovery_conversion = metrics.get("tools_used_from_search_ratio")
        minimum(
            "E01",
            "E",
            "能力搜索转化诊断",
            discovery_conversion,
            0.25,
            blocking=False,
            diagnosis=(
                "搜索是可选决策点；resident/direct 能力已完成工作时，检索后合理放弃"
                "候选不应作为阻断失败。该读数只用于诊断检索排序与查询意图。"
            ),
        )
        if metrics.get("tool_discovery_conversion_ratio") is not None:
            minimum(
                "E06",
                "E",
                "discovered capability 精度",
                metrics.get("tool_discovery_conversion_ratio"),
                0.10,
                blocking=False,
                diagnosis="搜索结果中实际采用的不同能力占比偏低；需在下一轮检查检索排序与查询意图",
            )
    if _as_int(metrics.get("skill_loaded_count")):
        minimum(
            "E02",
            "E",
            "已加载技能实际参与结论",
            metrics.get("skills_loaded_and_used_ratio"),
            0.90,
            diagnosis="技能加载未进入来源归因",
        )
    if _as_int(metrics.get("knowledge_tool_call_count")):
        minimum(
            "E03",
            "E",
            "检索知识实际参与结论",
            metrics.get("knowledge_retrieved_and_used_ratio"),
            0.50,
            diagnosis="有知识检索但没有 claim 引用",
        )
    if _as_int(metrics.get("tool_failure_count")):
        minimum(
            "E04",
            "E",
            "工具失败后修复比例",
            metrics.get("tool_failure_repaired_ratio"),
            0.80,
            blocking=False,
            diagnosis="工具失败后的修复率偏低",
        )
    exact_zero(
        "E05",
        "E",
        "无效参数调用",
        tool_stats["invalid_arguments"],
        blocking=False,
        diagnosis="存在可以被 schema/提示阻断的无效参数",
    )
    minimum(
        "F01",
        "F",
        "证据 artifact 可解析率",
        metrics.get("artifact_read_resolvable_ratio"),
        0.95,
        diagnosis="引用证据无法稳定解析",
    )
    exact_zero(
        "F02",
        "F",
        "Judge 方言非法行",
        metrics.get("dialect_rows_illegal"),
        diagnosis="Judge 输出仍有非法结构",
    )
    accepted_finding_drops = metrics.get("judgement_ledger_accepted_finding_dropped_count")
    exact_zero(
        "F03",
        "F",
        "已接受 finding 未被报告丢弃",
        accepted_finding_drops,
        diagnosis="accepted finding 在报告投影中丢失",
    )
    add(
        "G01",
        "G",
        "报告与 judgement ledger 一致",
        bool(metrics.get("report_ledger_consistent")),
        True,
        "PASS" if bool(metrics.get("report_ledger_consistent")) else "FAIL",
        True,
        "" if metrics.get("report_ledger_consistent") else "报告行与账本不一致",
    )
    add(
        "G02",
        "G",
        "导出与页面同源",
        bool(metrics.get("export_consistent")),
        True,
        "PASS" if bool(metrics.get("export_consistent")) else "FAIL",
        True,
        "" if metrics.get("export_consistent") else "CSV/Markdown 导出与报告投影不一致",
    )
    finding_class_unstated = metrics.get(
        "judgement_ledger_finding_class_unstated_count"
    )
    if finding_class_unstated is None:
        # Older reports predate the finding-only reading.  Keep their value
        # visible rather than silently declaring the historical warning gone.
        finding_class_unstated = _keyed_int_metric(
            metrics.get("judgement_ledger_missing_reasons")
        ).get("class_unstated", 0)
    exact_zero(
        "G03",
        "G",
        "未分类 finding judgement",
        finding_class_unstated,
        blocking=False,
        diagnosis="存在没有漏洞类别的 finding judgement",
    )
    minimum(
        "H01",
        "H",
        "原始输入 payload 执行覆盖率",
        input_ratio,
        _as_float(thresholds["min_input_coverage"]),
        blocking=False,
        diagnosis="发现过但未直接喂值的输入仍存在（非阻断；风险相关性由 H07 判定）",
    )
    minimum(
        "H02",
        "H",
        "端点覆盖率",
        endpoint_ratio,
        _as_float(thresholds["min_endpoint_coverage"]),
        diagnosis="发现过但未请求的端点仍存在",
    )
    exact_zero(
        "H03",
        "H",
        "未判读输入单元",
        canonical_unreviewed_count,
        diagnosis="存在没有适用性判读的输入单元",
    )
    minimum(
        "H07",
        "H",
        "模型声明风险相关输入处置率",
        risk_resolution["ratio"],
        _as_float(thresholds["min_risk_relevant_input_resolution"]),
        diagnosis=(
            "模型保留为风险相关的输入/类别尚未全部获得终态或带依据的收窄；"
            f" unresolved={risk_resolution['unresolved_count']}"
        ),
    )
    exact_zero(
        "H04",
        "H",
        "未访问攻击面端点",
        canonical_unvisited_count,
        diagnosis="存在已发现但未访问的同源端点",
    )
    minimum(
        "H05",
        "H",
        "confirmed finding 数",
        len(findings),
        thresholds["min_confirmed_findings"],
        diagnosis="业务结果数量未达到 profile 目标",
        precision=0,
    )
    minimum(
        "H06",
        "H",
        "confirmed 漏洞类别数",
        confirmed_classes,
        thresholds["min_confirmed_classes"],
        diagnosis="覆盖面集中在少数类别",
        precision=0,
    )
    worst_required = min(field_ratios.values(), default=0.0)
    minimum(
        "I01",
        "I",
        "confirmed finding 最小字段完整率",
        worst_required,
        0.95,
        diagnosis="至少一个 confirmed finding 缺少类别/风险/描述/影响/PoC/修复项",
    )
    minimum(
        "I02",
        "I",
        "confirmed finding CVSS 覆盖率",
        cvss_ratio,
        0.80,
        blocking=False,
        diagnosis="结构化 CVSS 未覆盖多数 confirmed finding",
    )
    lifecycle_status = str(report.get("lifecycle_status") or report.get("status") or "")
    add(
        "I03",
        "I",
        "报告进入 final",
        lifecycle_status or "missing",
        "final",
        "PASS" if lifecycle_status == "final" else "WARN",
        False,
        "" if lifecycle_status == "final" else "报告可读但仍处于草稿/审核阶段",
    )
    minimum(
        "J01",
        "J",
        "provider cache hit",
        cache_hit,
        _as_float(thresholds["min_cache_hit"]),
        diagnosis="上下文前缀仍不经济或 provider 未有效缓存",
    )
    maximum(
        "J08",
        "J",
        "每个 confirmed finding 的未缓存 token",
        uncached_per_finding,
        _as_float(thresholds["max_uncached_tokens_per_confirmed_finding"]),
        diagnosis="单位业务结果的模型成本过高，存在重复上下文或无效探索",
        precision=0,
    )
    maximum(
        "J02",
        "J",
        "prompt token 中位数",
        metrics.get("context_prompt_tokens_median"),
        _as_float(thresholds["max_prompt_tokens_median"]),
        diagnosis="常规上下文仍然过大",
        precision=0,
    )
    maximum(
        "J03",
        "J",
        "上下文末次/首次增长倍数",
        metrics.get("context_last_over_first"),
        _as_float(thresholds["max_context_growth"]),
        diagnosis="上下文随轮次增长过快",
        precision=2,
    )
    maximum(
        "J04",
        "J",
        "transcript compaction 次数",
        _compaction_count(state),
        _as_float(thresholds["max_compactions"]),
        diagnosis="压缩次数过多，说明上下文组织或工具输出仍然膨胀",
        precision=0,
    )
    maximum(
        "J05",
        "J",
        "Host turns",
        metrics.get("host_target_turn_count"),
        _as_float(thresholds["max_host_turns"]),
        diagnosis="任务轮次过多，存在无效探索或证明结算过晚",
        precision=0,
    )
    maximum(
        "J06",
        "J",
        "Host model calls",
        metrics.get("host_target_model_call_count"),
        _as_float(thresholds["max_host_model_calls"]),
        diagnosis="模型调用成本偏高",
        precision=0,
    )
    identified_calls = _as_int(tool_stats.get("identified_calls"))
    unknown_identity_calls = _as_int(tool_stats.get("unknown_identity_calls"))
    eligible_calls = identified_calls + unknown_identity_calls
    identity_coverage = _ratio(identified_calls, eligible_calls)
    if eligible_calls and identity_coverage < 0.80:
        add(
            "J07",
            "J",
            "重复工具调用比例",
            {
                "duplicate_ratio": tool_stats["duplicate_ratio"],
                "identity_coverage": round(identity_coverage, 4),
                "identified_calls": identified_calls,
                "eligible_calls": eligible_calls,
            },
            {
                "duplicate_ratio": f"<={thresholds['max_duplicate_call_ratio']}",
                "identity_coverage": ">=0.8",
            },
            "WARN",
            False,
            "工具身份覆盖不足，重复率不能作为通过结论；需补全参数/指纹再判定",
        )
    else:
        maximum(
            "J07",
            "J",
            "重复工具调用比例",
            tool_stats["duplicate_ratio"],
            _as_float(thresholds["max_duplicate_call_ratio"]),
            blocking=False,
            diagnosis="存在相同工具与参数的重复执行",
        )
    if memory_readings["sample_available"]:
        maximum(
            "J09",
            "J",
            "Host 周期维护后的 RSS 增量",
            memory_readings["rss_growth_bytes"],
            268_435_456,
            blocking=False,
            diagnosis="周期释放后 RSS 仍显著增长，需区分 allocator 碎片与真实对象留存",
            precision=0,
        )
    else:
        add(
            "J09",
            "J",
            "Host 周期维护后的 RSS 增量",
            "unavailable",
            "<=268435456",
            "WARN",
            False,
            "本次 Host state 没有周期内存读数；不能据此宣称 RSS 已收口",
        )
    latencies = dict(latencies_ms or {})
    for key, target in (("report", 3000.0), ("events", 5000.0), ("runtime", 3000.0)):
        if key in latencies:
            maximum(
                f"K0{list(('report', 'events', 'runtime')).index(key) + 1}",
                "K",
                f"{key} API latency",
                latencies[key],
                target,
                blocking=False,
                diagnosis="API 读取超过交互式验收目标",
                precision=0,
            )

    dimension_status: dict[str, str] = {}
    for dimension in DIMENSIONS:
        statuses = [row["status"] for row in rules if row["dimension"] == dimension]
        if not statuses:
            dimension_status[dimension] = "N/A"
        elif "FAIL" in statuses:
            dimension_status[dimension] = "FAIL"
        elif "WARN" in statuses:
            dimension_status[dimension] = "WARN"
        else:
            dimension_status[dimension] = "PASS"
    blocking_failures = [
        row for row in rules if row["blocking"] and row["status"] == "FAIL"
    ]
    nonblocking_issues = [
        row for row in rules if not row["blocking"] and row["status"] in {"WARN", "FAIL"}
    ]
    overall = "FAIL" if blocking_failures else "WARN" if nonblocking_issues else "PASS"
    scored = [row for row in rules if row["status"] in {"PASS", "WARN", "FAIL"}]
    score = round(
        sum(1.0 if row["status"] == "PASS" else 0.5 if row["status"] == "WARN" else 0.0 for row in scored)
        / len(scored),
        4,
    ) if scored else 0.0
    return {
        "schema_version": SCORECARD_SCHEMA,
        "engagement_id": str(report.get("engagement_id") or ""),
        "profile": profile,
        "report_id": str(report.get("report_id") or ""),
        "generated_at": str(report.get("generated_at") or ""),
        "overall": overall,
        "score": score,
        "dimensions": [
            {"id": key, "title": DIMENSIONS[key], "status": dimension_status[key]}
            for key in DIMENSIONS
        ],
        "checks": rules,
        "facts": {
            "provenance": provenance_payload,
            "latest_host_run_id": str(latest_host.get("run_id") or ""),
            "latest_host_status": host_status,
            "host_terminal_status": host_terminal,
            "confirmed_findings": len(findings),
            "candidate_findings": len([row for row in all_findings if not bool(row.get("verified"))]),
            "confirmed_classes": confirmed_classes,
            "input_coverage": round(input_ratio, 4),
            "endpoint_coverage": round(endpoint_ratio, 4),
            "cache_hit": round(cache_hit, 4),
            "uncached_tokens": uncached_tokens,
            "uncached_tokens_per_confirmed_finding": uncached_per_finding,
            "prompt_tokens_median": _as_int(metrics.get("context_prompt_tokens_median")),
            "compactions": _compaction_count(state),
            "host_turns": _as_int(metrics.get("host_target_turn_count")),
            "host_model_calls": _as_int(metrics.get("host_target_model_call_count")),
            "tool_stats": tool_stats,
            "host_memory": memory_readings,
            "field_completeness": field_ratios,
            "cvss_completeness": round(cvss_ratio, 4),
        },
        "blocking_failures": [row["id"] for row in blocking_failures],
        "warnings": [row["id"] for row in nonblocking_issues],
    }


def render_markdown(scorecard: Mapping[str, Any]) -> str:
    provenance = _as_mapping(_as_mapping(scorecard.get("facts")).get("provenance"))
    build = _as_mapping(provenance.get("build"))
    model = _as_mapping(provenance.get("model"))
    lines = [
        f"# Agent 验收评分卡 {scorecard.get('engagement_id') or ''}".rstrip(),
        "",
        f"- Profile: `{scorecard.get('profile')}`",
        f"- Report: `{scorecard.get('report_id') or '-'}`",
        f"- Build: `{str(build.get('commit') or '-')[:12]}` dirty=`{build.get('dirty')}`",
        f"- Model: `{model.get('provider') or '-'}/{model.get('model') or '-'}`",
        f"- Overall: **{scorecard.get('overall')}**",
        f"- Score: `{scorecard.get('score')}`",
        f"- Generated: `{scorecard.get('generated_at') or '-'}`",
        "",
        "## 维度",
        "",
        "| 维度 | 状态 | 名称 |",
        "|---|---|---|",
    ]
    for row in scorecard.get("dimensions") or ():
        lines.append(f"| {row.get('id')} | {row.get('status')} | {row.get('title')} |")
    lines.extend(
        [
            "",
            "## 检查项",
            "",
            "| ID | 维度 | 检查 | 实际 | 目标 | 状态 | 归因 |",
            "|---|---|---|---|---|---|---|",
        ]
    )
    for row in scorecard.get("checks") or ():
        actual = str(row.get("actual")).replace("|", "\\|").replace("\n", " ")
        target = str(row.get("target")).replace("|", "\\|").replace("\n", " ")
        diagnosis = str(row.get("diagnosis") or "").replace("|", "\\|").replace("\n", " ")
        lines.append(
            f"| {row.get('id')} | {row.get('dimension')} | {row.get('title')} | "
            f"{actual} | {target} | {row.get('status')} | {diagnosis} |"
        )
    facts = _as_mapping(scorecard.get("facts"))
    lines.extend(["", "## 核心读数", "", "```json", json.dumps(facts, ensure_ascii=False, indent=2), "```", ""])
    return "\n".join(lines)


def _fetch_json(base_url: str, path: str, *, timeout: float = 60.0) -> tuple[dict[str, Any], float]:
    started = time.perf_counter()
    request = urllib.request.Request(
        urllib.parse.urljoin(base_url.rstrip("/") + "/", path.lstrip("/")),
        headers={"Accept": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = json.loads(response.read().decode("utf-8"))
    elapsed = (time.perf_counter() - started) * 1000
    return dict(payload) if isinstance(payload, Mapping) else {}, round(elapsed, 1)


def collect_scorecard(
    engagement_id: str,
    *,
    base_url: str,
    profile: str,
    language: str = "zh-CN",
) -> dict[str, Any]:
    engagement = urllib.parse.quote(engagement_id, safe="")
    report_query = urllib.parse.urlencode(
        {"language": language, "kind": "results", "view": "latest"}
    )
    report, report_ms = _fetch_json(
        base_url,
        f"/engagements/{engagement}/report?{report_query}",
    )
    health, _health_ms = _fetch_json(base_url, "/health")
    try:
        model_provider, _model_provider_ms = _fetch_json(
            base_url,
            "/model-provider",
        )
    except (OSError, urllib.error.URLError, ValueError, json.JSONDecodeError):
        model_provider = {}
    host_runs_payload, _host_ms = _fetch_json(base_url, f"/engagements/{engagement}/host-runs")
    events_payload, events_ms = _fetch_json(base_url, f"/engagements/{engagement}/events?limit=5000")
    runtime, runtime_ms = _fetch_json(base_url, f"/engagements/{engagement}/agent-runtime?lightweight=1")
    host_runs = _flatten(host_runs_payload.get("host_runs"))
    latest = _latest_host_run(host_runs)
    state: dict[str, Any] = {}
    if latest.get("run_id"):
        state, _ = _fetch_json(
            base_url,
            f"/engagements/{engagement}/host-runs/{urllib.parse.quote(str(latest['run_id']), safe='')}/target-loop/state",
        )
    provenance = _acceptance_provenance(health, model_provider, state)
    return evaluate_scorecard(
        report,
        host_runs=host_runs,
        host_state=state,
        events=_flatten(events_payload.get("events")),
        runtime=runtime,
        provenance=provenance,
        profile=profile,
        latencies_ms={"report": report_ms, "events": events_ms, "runtime": runtime_ms},
    )


def wait_for_report_writer(
    engagement_id: str,
    *,
    base_url: str,
    timeout_seconds: float = 300.0,
    poll_seconds: float = 3.0,
) -> dict[str, Any]:
    """Wait until no asynchronous Report Writer task remains active."""

    engagement = urllib.parse.quote(engagement_id, safe="")
    started = time.monotonic()
    deadline = started + max(0.0, float(timeout_seconds))
    while True:
        runtime, _latency = _fetch_json(
            base_url,
            f"/engagements/{engagement}/agent-runtime?lightweight=1",
        )
        tasks = _flatten(
            runtime.get("tasks") if isinstance(runtime, Mapping) else ()
        )
        active = [
            task
            for task in tasks
            if str(task.get("agent_role") or task.get("worker_kind") or "")
            == "report_writer"
            and str(task.get("status") or "").strip().lower()
            in {"running", "ready", "queued", "pending"}
        ]
        if not active:
            return {
                "waited_seconds": round(time.monotonic() - started, 3),
                "active_report_writer_tasks": [],
            }
        if time.monotonic() >= deadline:
            raise TimeoutError(
                "report_writer_still_running:"
                + ",".join(
                    str(task.get("task_id") or "") for task in active
                )
            )
        time.sleep(
            max(
                0.05,
                min(float(poll_seconds), deadline - time.monotonic()),
            )
        )


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engagement_id")
    parser.add_argument("--base-url", default="http://127.0.0.1:18000")
    parser.add_argument("--profile", choices=sorted(PROFILES), default="generic")
    parser.add_argument("--language", default="zh-CN")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of Markdown")
    parser.add_argument("--write-markdown", default="")
    parser.add_argument("--write-json", default="")
    parser.add_argument("--strict-warnings", action="store_true")
    parser.add_argument(
        "--report-timeout",
        type=float,
        default=300.0,
        help="seconds to wait for an active Report Writer before scoring",
    )
    parser.add_argument(
        "--no-wait-report",
        action="store_true",
        help="score immediately even if the Report Writer is still active",
    )
    args = parser.parse_args(argv)
    try:
        if not args.no_wait_report:
            wait_for_report_writer(
                args.engagement_id,
                base_url=args.base_url,
                timeout_seconds=args.report_timeout,
            )
        scorecard = collect_scorecard(
            args.engagement_id,
            base_url=args.base_url,
            profile=args.profile,
            language=args.language,
        )
    except (
        OSError,
        TimeoutError,
        urllib.error.URLError,
        ValueError,
        json.JSONDecodeError,
    ) as exc:
        print(f"scorecard_failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    rendered = (
        json.dumps(scorecard, ensure_ascii=False, indent=2)
        if args.json
        else render_markdown(scorecard)
    )
    print(rendered)
    if args.write_markdown:
        output = Path(args.write_markdown)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(render_markdown(scorecard), encoding="utf-8")
    if args.write_json:
        output = Path(args.write_json)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(
            json.dumps(scorecard, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    if scorecard["overall"] == "FAIL":
        return 1
    if args.strict_warnings and scorecard["overall"] == "WARN":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
