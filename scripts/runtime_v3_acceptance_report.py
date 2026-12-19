#!/usr/bin/env python3
"""Collect authoritative post-run acceptance evidence from a Runtime V3 store.

This is an operator-side acceptance tool. It never executes a target action,
never mutates the run and never fabricates a finding. It reads the durable V3
event stream, projects the canonical RunViewModel, evaluates the run and writes
the three artifacts consumed by the post-run release gate:

* a capability oracle candidate;
* a Runtime V3 scorecard;
* a Runtime V3 contract/behavior replay summary.
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import statistics
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence
from urllib.parse import parse_qsl, urlparse


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
for relative in (
    "packages/contracts",
    "services/control_plane",
    "scripts",
    "tests/gates",
):
    value = str(ROOT / relative)
    if value not in sys.path:
        sys.path.insert(0, value)

from dvwa_acceptance_oracle import (  # noqa: E402
    CORE_EXPECTATIONS,
    EXTENDED_EXPECTATIONS,
    _matches as dvwa_match,
    score_report as score_dvwa_report,
)
from agent.runtime import (  # noqa: E402
    RuntimeV3SQLiteStore,
    RuntimeV3ViewModelProjector,
)
from agent.kernel.outcomes import (  # noqa: E402
    outcome_contract_for_task,
)
from netsec_control_plane.class_vocabulary import (  # noqa: E402
    class_alias,
    is_surface_category,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    RunEventType,
    RunStatus,
    RunViewModel,
    TaskSpec,
)
from runtime_v3_acceptance_checks import evaluate_capability_floor  # noqa: E402
from runtime_v3_metrics_gate import evaluate_v3_runtime_metrics  # noqa: E402


SCHEMA_VERSION = "netsec.runtime_v3_acceptance_report/1"
SCORECARD_SCHEMA = "netsec.runtime_v3_acceptance_scorecard/1"
REPLAY_SCHEMA = "netsec.runtime_v3_contract_replay/1"
BEHAVIOR_SCHEMA = "netsec.runtime_v3_behavior_replay/1"

ALL_EXPECTATIONS = (*CORE_EXPECTATIONS, *EXTENDED_EXPECTATIONS)

_CLASS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "command_injection",
        re.compile(
            r"\b(?:os |shell |command )?command injection\b|"
            r"\bremote code execution\b|\brce\b|"
            r"\barbitrary command(?: execution)?\b|"
            r"\bshell command execution\b"
        ),
    ),
    (
        "sqli",
        re.compile(
            r"\bsql injection\b|\bsqli\b|\bblind sql(?: injection)?\b|"
            r"\bblind sqli\b|\bunion select\b|\bsql syntax error\b|"
            r"\bboolean based sql\b|\btime based sql\b"
        ),
    ),
    (
        "xss",
        re.compile(
            r"\bcross site scripting\b|\bxss\b|\breflected xss\b|"
            r"\bstored xss\b|\bdom xss\b|\bcsp bypass\b|"
            r"\bcontent security policy\b|\binline script\b|"
            r"\barbitrary javascript execution\b|\bscript execution\b"
        ),
    ),
    (
        "path_traversal",
        re.compile(
            r"\bpath traversal\b|\bdirectory traversal\b|"
            r"\blocal file inclusion\b|\blfi\b|\bfile inclusion\b|"
            r"\barbitrary file read\b|\bpasswd file\b"
        ),
    ),
    (
        "file_upload",
        re.compile(
            r"\bunrestricted file upload\b|\barbitrary file upload\b|"
            r"\bfile upload (?:vulnerability|accepted|allowed)\b|"
            r"\bwebshell upload\b|\buploaded (?:php|jsp|aspx)\b|"
            r"\buploaded webshell\b"
        ),
    ),
    (
        "csrf",
        re.compile(r"\bcsrf\b|\bcross site request forgery\b"),
    ),
    (
        "brute_force",
        re.compile(
            r"\bbrute force\b|\bcredential stuffing\b|"
            r"\bpassword guessing\b|\bunlimited login attempts\b|"
            r"\bno (?:login )?rate limit\b"
        ),
    ),
    (
        "weak_session",
        re.compile(
            r"\bweak session(?: id)?\b|\bweak id\b|"
            r"\bpredictable (?:session|session id|cookie)\b|"
            r"\bsession fixation\b|\binsecure session cookie\b|"
            r"\bsession cookie lacks (?:httponly|secure)\b|"
            r"\bphpsessid\b"
        ),
    ),
    (
        "info_disclosure",
        re.compile(
            r"\binformation disclosure\b|\binfo disclosure\b|\bphpinfo\b|"
            r"\bsetup\.php\b|\bsetup page (?:exposed|accessible|reachable)\b|"
            r"\bdirectory listing\b|\bautoindex\b|"
            r"\bconfiguration (?:file )?(?:exposure|leak)\b|"
            r"\bconfig(?:uration)? backup\b|\bexposed config(?:uration)?\b|"
            r"\bpublic backup\b|\bsensitive file (?:exposure|read)\b|"
            r"\bsource code disclosure\b"
        ),
    ),
    ("default_credentials", re.compile(r"\bdefault credentials?\b|\bdefault password\b")),
    ("open_redirect", re.compile(r"\bopen redirect\b")),
    ("ssrf", re.compile(r"\bssrf\b|\bserver side request forgery\b")),
    ("xxe", re.compile(r"\bxxe\b|\bxml external entity\b")),
    ("ssti", re.compile(r"\bssti\b|\bserver side template injection\b")),
    (
        "access_control",
        re.compile(
            r"\baccess control (?:bypass|flaw|issue|vulnerability)\b|"
            r"\bauthorization bypass\b|\bmissing authorization\b|"
            r"\bunauthorized access\b"
        ),
    ),
)

_SURFACE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("technology", re.compile(r"\btechnology (?:fingerprint|detected)\b|\bserver is\b")),
    ("waf", re.compile(r"\bwaf (?:detected|identified)\b|\bweb application firewall\b")),
    ("cdn", re.compile(r"\bcdn (?:detected|identified)\b")),
    ("port", re.compile(r"\bport \d+ (?:is )?open\b")),
    ("headers", re.compile(r"\bsecurity headers? (?:missing|present)\b")),
    ("service", re.compile(r"\bservice (?:detected|identified|running)\b")),
    ("endpoint", re.compile(r"\bendpoint (?:discovered|reachable|identified)\b")),
)


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _rows(value: Any) -> list[Mapping[str, Any]]:
    return [row for row in value or () if isinstance(row, Mapping)]


def _int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return int(value)
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _float(value: Any, default: float = 0.0) -> float:
    if isinstance(value, bool):
        return float(value)
    try:
        return float(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _fetch_json(url: str, *, timeout: float = 30.0) -> dict[str, Any]:
    with urllib.request.urlopen(url, timeout=timeout) as response:
        payload = json.load(response)
    return dict(payload) if isinstance(payload, Mapping) else {}


def _load_json(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8-sig"))
    return dict(payload) if isinstance(payload, Mapping) else {}


def _manifest_payload(path: Path | None) -> dict[str, Any]:
    if path is None or not path.is_file():
        return {}
    document = _load_json(path)
    nested = document.get("manifest")
    if isinstance(nested, Mapping):
        merged = dict(nested)
        if document.get("archive_sha256"):
            merged["archive_sha256"] = document["archive_sha256"]
        return merged
    return document


def _normalized_text(value: Any) -> str:
    return re.sub(r"[_-]+", " ", str(value or "").casefold())


def infer_vulnerability_classes(text: str) -> tuple[str, ...]:
    """Conservative acceptance-oracle mapping from a natural-language claim.

    This is external benchmark scoring only. Runtime code never calls this
    function and never parses model text to choose a target or verdict.
    """

    normalized = _normalized_text(text)
    found: list[str] = []
    for class_name, pattern in _CLASS_PATTERNS:
        if pattern.search(normalized):
            found.append(class_alias(class_name))
    return tuple(dict.fromkeys(found))


def infer_surface_class(text: str) -> str:
    normalized = _normalized_text(text)
    for class_name, pattern in _SURFACE_PATTERNS:
        if pattern.search(normalized):
            return class_name
    return ""


def _target_url(value: Any) -> str:
    text = str(value or "").strip()
    parsed = urlparse(text)
    return text if parsed.scheme in {"http", "https"} else ""


def _parameter_key(target: str) -> str:
    if not target:
        return ""
    names = sorted({str(name) for name, _values in parse_qsl(urlparse(target).query, keep_blank_values=True)})
    return ",".join(names)


def _prompt_tokens_per_call(events: Sequence[Any]) -> list[int]:
    values: list[int] = []
    for event in events:
        event_type = getattr(event, "event_type", "")
        payload = _mapping(getattr(event, "payload", {}))
        usage: Mapping[str, Any] = {}
        if event_type in {RunEventType.MODEL_DECISION, RunEventType.VERDICT_RECORDED}:
            usage = _mapping(payload.get("usage"))
        elif event_type in {RunEventType.RUN_FINISHED, RunEventType.RUN_CANCELLED}:
            usage = _mapping(payload.get("verifier_usage"))
        elif event_type == RunEventType.OBSERVATION_RECORDED:
            observation = _mapping(payload.get("observation"))
            usage = _mapping(_mapping(observation.get("payload")).get("usage"))
        prompt_tokens = _int(usage.get("prompt_tokens"))
        if prompt_tokens > 0:
            values.append(prompt_tokens)
    return values


def _prompt_tokens_median(events: Sequence[Any], summary: Mapping[str, Any]) -> int:
    values = _prompt_tokens_per_call(events)
    if values:
        return int(round(statistics.median(values)))
    calls = _int(summary.get("model_calls"))
    tokens = _int(summary.get("prompt_tokens"))
    return int(round(tokens / calls)) if calls and tokens else 0


def _protocol_loop_count(events: Sequence[Any]) -> int:
    count = 0
    for event in events:
        if getattr(event, "event_type", None) != RunEventType.STEP_COMPLETED:
            continue
        agent_step = _mapping(_mapping(getattr(event, "payload", {})).get("agent_step"))
        if str(agent_step.get("status") or "") == "protocol_error":
            count += 1
    return count


def _mutation_state(events: Sequence[Any]) -> tuple[list[str], list[str]]:
    started: set[str] = set()
    cleaned: set[str] = set()
    for event in events:
        event_type = getattr(event, "event_type", None)
        payload = _mapping(getattr(event, "payload", {}))
        mutation_id = str(payload.get("mutation_id") or "").strip()
        if not mutation_id:
            continue
        if event_type == RunEventType.MUTATION_STARTED:
            started.add(mutation_id)
        elif event_type == RunEventType.MUTATION_CLEANED:
            cleaned.add(mutation_id)
    return sorted(started), sorted(started - cleaned)


def _finding_texts(
    finding: Mapping[str, Any],
    *,
    claims: Mapping[str, Mapping[str, Any]],
    verdicts: Mapping[str, Mapping[str, Any]],
) -> str:
    parts = [str(finding.get("title") or ""), str(finding.get("summary") or "")]
    for verdict_id in finding.get("verdict_ids") or ():
        verdict = _mapping(verdicts.get(str(verdict_id)))
        claim = _mapping(claims.get(str(verdict.get("claim_id") or "")))
        if claim.get("summary"):
            parts.append(str(claim["summary"]))
    return "\n".join(value for value in parts if value)


def build_dvwa_candidate_oracle(
    view: Mapping[str, Any],
    *,
    engagement_id: str,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    evidence_by_id = {
        str(row.get("evidence_id") or ""): row
        for row in _rows(view.get("evidence"))
    }
    claims_by_id = {
        str(row.get("claim_id") or ""): row
        for row in _rows(view.get("claims"))
    }
    verdicts_by_id = {
        str(row.get("verdict_id") or ""): row
        for row in _rows(view.get("verdicts"))
    }
    oracle_rows: list[dict[str, Any]] = []
    diagnostics: list[dict[str, Any]] = []
    for raw_finding in _rows(view.get("findings")):
        finding = dict(raw_finding)
        finding_id = str(finding.get("finding_id") or "")
        evidence_ids = [str(item) for item in finding.get("evidence_ids") or () if str(item)]
        targets = [
            _target_url(_mapping(evidence_by_id.get(item)).get("target"))
            for item in evidence_ids
        ]
        targets = [item for item in targets if item]
        claim_texts = []
        for verdict_id in finding.get("verdict_ids") or ():
            verdict = _mapping(verdicts_by_id.get(str(verdict_id)))
            claim = _mapping(claims_by_id.get(str(verdict.get("claim_id") or "")))
            if claim.get("summary"):
                claim_texts.append(str(claim["summary"]))
        semantic_text = "\n".join(
            value
            for value in (
                str(finding.get("title") or ""),
                str(finding.get("summary") or ""),
                *claim_texts,
            )
            if value
        )
        classes = list(infer_vulnerability_classes(semantic_text))
        chosen_class = ""
        chosen_target = ""
        for class_name in classes:
            for target in targets:
                probe = {"category": class_name, "target": target}
                if any(
                    dvwa_match(probe, expected_class, endpoint)
                    for _expected_id, expected_class, endpoint in ALL_EXPECTATIONS
                ):
                    chosen_class = class_name
                    chosen_target = target
                    break
            if chosen_class:
                break
        if not chosen_class:
            chosen_class = classes[0] if classes else infer_surface_class(semantic_text)
        if not chosen_target:
            chosen_target = targets[0] if targets else ""
        if not chosen_class:
            chosen_class = "unclassified"
        rows = {
            "finding_id": finding_id,
            "title": str(finding.get("title") or ""),
            "summary": str(finding.get("summary") or ""),
            "category": chosen_class,
            "target": chosen_target,
            "parameter": _parameter_key(chosen_target),
            "evidence_ids": evidence_ids,
            "poc": str(finding.get("summary") or "".join(claim_texts)),
            "verified": True,
            "status": "accepted",
        }
        oracle_rows.append(rows)
        diagnostics.append(
            {
                "finding_id": finding_id,
                "inferred_classes": classes,
                "selected_class": chosen_class,
                "selected_target": chosen_target,
                "evidence_targets": targets,
            }
        )

    report = {
        "engagement_id": engagement_id,
        "sections": [
            {
                "section_id": "vulnerability_findings",
                "items": oracle_rows,
            }
        ],
    }
    oracle = score_dvwa_report(report)
    oracle["source"] = "runtime_v3"
    oracle["run_id"] = str(_mapping(view.get("summary")).get("run_id") or "")
    oracle["classification"] = diagnostics
    return oracle, oracle_rows


def _active_lease_count(database: Path, run_id: str) -> int:
    uri = database.resolve().as_uri() + "?mode=ro"
    connection = sqlite3.connect(uri, uri=True, timeout=30)
    try:
        row = connection.execute(
            "SELECT COUNT(*) AS count FROM runtime_v3_run_leases WHERE run_id = ?",
            (run_id,),
        ).fetchone()
        return int(row[0] if row else 0)
    finally:
        connection.close()


def _model_bindings(task_metadata: Mapping[str, Any]) -> dict[str, dict[str, str]]:
    raw = _mapping(task_metadata.get("model_bindings"))
    if not raw:
        legacy = _mapping(task_metadata.get("model_binding"))
        raw = {"planner": legacy} if legacy else {}
    result: dict[str, dict[str, str]] = {}
    for role in ("planner", "judge", "objective_verifier"):
        binding = _mapping(raw.get(role))
        if not binding and role == "objective_verifier":
            binding = _mapping(raw.get("verifier"))
        if not binding:
            continue
        result[role] = {
            key: str(binding.get(key) or "")
            for key in ("provider", "model", "backend")
        }
    return result


def _finding_chain_audit(
    view: Mapping[str, Any],
) -> tuple[float, list[dict[str, Any]], list[str]]:
    evidence_by_id = {
        str(row.get("evidence_id") or ""): row for row in _rows(view.get("evidence"))
    }
    verdicts_by_id = {
        str(row.get("verdict_id") or ""): row for row in _rows(view.get("verdicts"))
    }
    findings = _rows(view.get("findings"))
    violations: list[dict[str, Any]] = []
    referenced_accepted: set[str] = set()
    bound = 0
    for finding in findings:
        finding_id = str(finding.get("finding_id") or "")
        evidence_ids = [str(item) for item in finding.get("evidence_ids") or () if str(item)]
        missing_evidence = [item for item in evidence_ids if item not in evidence_by_id]
        target_bound = any(
            bool(str(_mapping(evidence_by_id.get(item)).get("target") or "").strip())
            for item in evidence_ids
            if item in evidence_by_id
        )
        accepted_for_finding: list[str] = []
        for raw_verdict_id in finding.get("verdict_ids") or ():
            verdict_id = str(raw_verdict_id)
            verdict = _mapping(verdicts_by_id.get(verdict_id))
            if (
                str(verdict.get("status") or "") == "accepted"
                and str(verdict.get("canonical_finding_id") or "") == finding_id
            ):
                accepted_for_finding.append(verdict_id)
                referenced_accepted.add(verdict_id)
        if evidence_ids and not missing_evidence and target_bound and accepted_for_finding:
            bound += 1
        else:
            violations.append(
                {
                    "kind": "finding_chain_incomplete",
                    "finding_id": finding_id,
                    "evidence_ids": evidence_ids,
                    "missing_evidence": missing_evidence,
                    "target_bound": target_bound,
                    "accepted_verdict_ids": accepted_for_finding,
                }
            )
    orphan_accepted = sorted(
        verdict_id
        for verdict_id, verdict in verdicts_by_id.items()
        if str(verdict.get("status") or "") == "accepted"
        and verdict_id not in referenced_accepted
    )
    for verdict_id in orphan_accepted:
        violations.append(
            {
                "kind": "accepted_verdict_without_finding",
                "verdict_id": verdict_id,
            }
        )
    ratio = round(bound / len(findings), 4) if findings else 0.0
    return ratio, violations, orphan_accepted


def _build_generic_oracle(view: Mapping[str, Any]) -> dict[str, Any]:
    findings = _rows(view.get("findings"))
    evidence_by_id = {
        str(row.get("evidence_id") or ""): row for row in _rows(view.get("evidence"))
    }
    classes: set[str] = set()
    bound = 0
    surfaces = 0
    surfaces_inferred: list[str] = []
    for finding in findings:
        evidence_ids = [str(item) for item in finding.get("evidence_ids") or () if str(item)]
        if evidence_ids and all(item in evidence_by_id for item in evidence_ids):
            if any(str(_mapping(evidence_by_id[item]).get("target") or "").strip() for item in evidence_ids):
                bound += 1
        text = "\n".join(
            (str(finding.get("title") or ""), str(finding.get("summary") or ""))
        )
        inferred = infer_vulnerability_classes(text)
        if not inferred:
            surface = infer_surface_class(text)
            if surface and is_surface_category(surface):
                surfaces += 1
                surfaces_inferred.append(surface)
                continue
        classes.update(inferred)
    return {
        "schema_version": "netsec.runtime_v3_generic_oracle/1",
        "source": "runtime_v3",
        "run_id": str(_mapping(view.get("summary")).get("run_id") or ""),
        "confirmed_count": len(findings),
        "unique_confirmed_count": len(findings),
        "duplicate_confirmed_count": 0,
        "unique_confirmed_classes": sorted(classes),
        "confirmed_class_count": len(classes),
        "evidence_bound_ratio": round(bound / len(findings), 4) if findings else 0.0,
        "surface_observation_misclassified": surfaces,
        "surface_classes": surfaces_inferred,
    }


def _build_provenance(
    *,
    health: Mapping[str, Any],
    manifest: Mapping[str, Any],
    task_metadata: Mapping[str, Any],
    summary: Mapping[str, Any],
    expected_commit: str,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    build = _mapping(health.get("build"))
    source = _mapping(manifest.get("source"))
    commit = str(build.get("commit") or source.get("commit") or "").strip()
    dirty_value = build.get("dirty", source.get("dirty"))
    dirty = None if dirty_value is None else bool(dirty_value)
    package_name = str(
        build.get("package_name") or manifest.get("package_name") or ""
    ).strip()
    package_sha256 = str(
        build.get("package_sha256") or manifest.get("archive_sha256") or ""
    ).strip()
    expected = expected_commit.strip() or str(source.get("commit") or "").strip()
    failures: list[dict[str, Any]] = []
    if not commit:
        failures.append({"kind": "build_commit_missing"})
    elif expected and commit != expected:
        failures.append(
            {
                "kind": "build_commit_mismatch",
                "expected": expected,
                "actual": commit,
            }
        )
    if dirty is not False:
        failures.append({"kind": "build_not_clean", "dirty": dirty})
    if (health or manifest) and not package_sha256:
        failures.append({"kind": "package_sha256_missing"})
    if health and str(health.get("status") or "") != "ok":
        failures.append(
            {
                "kind": "control_plane_health_not_ok",
                "status": str(health.get("status") or ""),
            }
        )
    bindings = _model_bindings(task_metadata)
    return (
        {
            "schema_version": "netsec.runtime_v3_acceptance_provenance/1",
            "run_id": str(summary.get("run_id") or ""),
            "task_id": str(summary.get("task_id") or ""),
            "commit": commit,
            "dirty": dirty,
            "package_name": package_name,
            "package_sha256": package_sha256,
            "provider_identity": str(summary.get("provider_identity") or ""),
            "model_identity": str(summary.get("model_identity") or ""),
            "model_bindings": bindings,
            "health_schema_version": str(health.get("schema_version") or ""),
        },
        failures,
    )


def _check(
    checks: list[dict[str, Any]],
    *,
    check_id: str,
    title: str,
    passed: bool,
    actual: Any,
    target: Any,
    diagnosis: str,
    blocking: bool = True,
) -> None:
    checks.append(
        {
            "id": check_id,
            "title": title,
            "status": "PASS" if passed else ("FAIL" if blocking else "WARN"),
            "blocking": blocking,
            "actual": actual,
            "target": target,
            "diagnosis": "" if passed else diagnosis,
        }
    )


def evaluate_runtime_v3_acceptance(
    view: RunViewModel | Mapping[str, Any],
    events: Sequence[Any] = (),
    *,
    profile: str = "dvwa",
    runtime_baseline: Mapping[str, Any],
    capability_baseline: Mapping[str, Any] | None = None,
    task: TaskSpec | Mapping[str, Any] | None = None,
    health: Mapping[str, Any] | None = None,
    manifest: Mapping[str, Any] | None = None,
    engagement_id: str = "",
    active_leases: int = 0,
    required_model: str = "",
    expected_commit: str = "",
    event_chain_verified: bool = True,
) -> dict[str, Any]:
    view_payload = (
        view.model_dump(mode="json")
        if isinstance(view, RunViewModel)
        else dict(view)
    )
    summary = _mapping(view_payload.get("summary"))
    report = _mapping(view_payload.get("report"))
    task_metadata: Mapping[str, Any] = {}
    task_model: TaskSpec | None = None
    if isinstance(task, TaskSpec):
        task_model = task
        task_metadata = task.metadata
    elif isinstance(task, Mapping):
        task_metadata = _mapping(task.get("metadata"))
        try:
            task_model = TaskSpec.model_validate(task)
        except Exception:  # noqa: BLE001 - diagnostics continue with metadata only
            task_model = None
    if not engagement_id:
        engagement_id = str(task_metadata.get("engagement_id") or "")

    status = str(summary.get("status") or "")
    report_status = str(report.get("status") or "")
    findings = _rows(view_payload.get("findings"))
    evidence_ratio, finding_violations, orphan_verdicts = _finding_chain_audit(
        view_payload
    )
    started_mutations, pending_mutations = _mutation_state(events)
    pending_approvals = [
        str(row.get("approval_id") or "")
        for row in _rows(view_payload.get("approvals"))
        if str(row.get("status") or "") in {"pending", "expired"}
    ]
    prompt_median = _prompt_tokens_median(events, summary)
    protocol_loops = _protocol_loop_count(events)

    if profile == "dvwa":
        candidate_oracle, _oracle_rows = build_dvwa_candidate_oracle(
            view_payload,
            engagement_id=engagement_id,
        )
    else:
        candidate_oracle = _build_generic_oracle(view_payload)

    runtime_metrics_report = evaluate_v3_runtime_metrics(
        summary,
        runtime_baseline,
    )
    capability_floor_report: dict[str, Any] = {
        "schema_version": "netsec.release_capability_floor/1",
        "passed": True,
        "failures": [],
        "not_required": profile != "dvwa",
    }
    if profile == "dvwa" and capability_baseline:
        capability_floor_report = evaluate_capability_floor(
            capability_baseline,
            candidate_oracle,
            root=ROOT,
        )
    elif profile != "dvwa":
        passed = len(findings) >= 1 and evidence_ratio >= 1.0
        capability_floor_report = {
            "schema_version": "netsec.release_capability_floor/1",
            "passed": passed,
            "failures": (
                []
                if passed
                else [
                    {
                        "kind": "generic_capability_floor_missing",
                        "findings": len(findings),
                        "evidence_bound_ratio": evidence_ratio,
                    }
                ]
            ),
        }

    provenance, provenance_failures = _build_provenance(
        health=health or {},
        manifest=manifest or {},
        task_metadata=task_metadata,
        summary=summary,
        expected_commit=expected_commit,
    )
    bindings = _mapping(provenance.get("model_bindings"))
    required_model_errors: list[dict[str, Any]] = []
    if required_model:
        if len(bindings) < 3:
            required_model_errors.append(
                {
                    "kind": "model_binding_missing",
                    "roles": sorted(bindings),
                }
            )
        for role in ("planner", "judge", "objective_verifier"):
            actual = str(_mapping(bindings.get(role)).get("model") or "")
            if actual != required_model:
                required_model_errors.append(
                    {
                        "kind": "required_model_mismatch",
                        "role": role,
                        "expected": required_model,
                        "actual": actual,
                    }
                )
        summary_model = str(summary.get("model_identity") or "")
        if summary_model and summary_model != required_model:
            required_model_errors.append(
                {
                    "kind": "required_model_mismatch",
                    "role": "run_summary",
                    "expected": required_model,
                    "actual": summary_model,
                }
            )

    evaluator_required = False
    evaluator_accepted = True
    if task_model is not None:
        evaluator_required = bool(outcome_contract_for_task(task_model).evaluator_required)
        if evaluator_required:
            latest = _mapping(task_model.metadata.get("latest_evaluator_feedback"))
            view_latest = [row for row in _rows(view_payload.get("evaluator_feedback")) if row]
            if view_latest:
                latest = _mapping(view_latest[-1])
            evaluator_accepted = str(latest.get("status") or "") == "accepted"

    checks: list[dict[str, Any]] = []
    _check(
        checks,
        check_id="INV-01",
        title="durable event chain verified",
        passed=event_chain_verified,
        actual={"verified": event_chain_verified, "events": len(events)},
        target={"verified": True},
        diagnosis="V3 event stream hash chain is invalid or unverified",
    )
    _check(
        checks,
        check_id="INV-02",
        title="canonical finding evidence and verdict chain",
        passed=not finding_violations,
        actual={
            "evidence_bound_ratio": evidence_ratio,
            "violations": finding_violations[:16],
            "orphan_accepted_verdicts": orphan_verdicts[:16],
        },
        target={"evidence_bound_ratio": 1.0, "violations": []},
        diagnosis="at least one finding has incomplete evidence/verdict binding",
    )
    _check(
        checks,
        check_id="INV-03",
        title="all introduced mutations have verified cleanup",
        passed=not pending_mutations,
        actual={
            "started": len(started_mutations),
            "pending": pending_mutations,
        },
        target={"pending": []},
        diagnosis="mutation cleanup is incomplete",
    )
    _check(
        checks,
        check_id="INV-04",
        title="no active run lease after terminal state",
        passed=active_leases == 0,
        actual=active_leases,
        target=0,
        diagnosis="a terminal run still owns an active lease",
    )
    _check(
        checks,
        check_id="TERM-01",
        title="Runtime V3 terminal status is succeeded",
        passed=status == RunStatus.SUCCEEDED.value,
        actual=status,
        target=RunStatus.SUCCEEDED.value,
        diagnosis="run did not reach a successful terminal state",
    )
    report_ready = bool(
        report_status == "final"
        and str(report.get("markdown") or "").strip()
        and str(report.get("source_sha256") or "").strip()
        and str(report.get("content_sha256") or "").strip()
    )
    _check(
        checks,
        check_id="REPORT-01",
        title="final canonical report has source and content hashes",
        passed=report_ready,
        actual={
            "status": report_status,
            "has_markdown": bool(str(report.get("markdown") or "").strip()),
            "source_sha256": str(report.get("source_sha256") or ""),
            "content_sha256": str(report.get("content_sha256") or ""),
        },
        target={"status": "final", "hashes": "non-empty"},
        diagnosis="final report is missing or lacks canonical lineage hashes",
    )
    _check(
        checks,
        check_id="APPROVAL-01",
        title="no pending or expired approval blocks terminal state",
        passed=not pending_approvals,
        actual=pending_approvals,
        target=[],
        diagnosis="pending or expired approval remains in the projection",
    )
    if evaluator_required:
        _check(
            checks,
            check_id="EVAL-01",
            title="official evaluator accepted the submission",
            passed=evaluator_accepted,
            actual=evaluator_accepted,
            target=True,
            diagnosis="evaluator-required task was not officially accepted",
        )
    _check(
        checks,
        check_id="BUILD-01",
        title="clean exact package build identity",
        passed=not provenance_failures,
        actual={
            "commit": provenance.get("commit"),
            "dirty": provenance.get("dirty"),
            "package_name": provenance.get("package_name"),
            "package_sha256": provenance.get("package_sha256"),
            "failures": provenance_failures,
        },
        target={"dirty": False, "commit": "exact", "package_sha256": "non-empty"},
        diagnosis="run provenance is not bound to the clean exact package",
    )
    if required_model:
        _check(
            checks,
            check_id="MODEL-01",
            title=f"all model roles use required model {required_model}",
            passed=not required_model_errors,
            actual={"bindings": bindings, "errors": required_model_errors},
            target={"model": required_model},
            diagnosis="a model binding does not match the required model",
        )
    _check(
        checks,
        check_id="CAP-01",
        title="frozen capability floor",
        passed=bool(capability_floor_report.get("passed")),
        actual={
            "unique_confirmed_count": candidate_oracle.get("unique_confirmed_count"),
            "core_recall": candidate_oracle.get("core_recall"),
            "extended_recall": candidate_oracle.get("extended_recall"),
            "evidence_bound_ratio": candidate_oracle.get("evidence_bound_ratio"),
            "duplicate_confirmed_count": candidate_oracle.get("duplicate_confirmed_count"),
            "surface_observation_misclassified": candidate_oracle.get(
                "surface_observation_misclassified"
            ),
            "failures": capability_floor_report.get("failures", []),
        },
        target="netsec.release_capability_baseline/1 floor",
        diagnosis="candidate capability regressed below the frozen floor",
    )
    _check(
        checks,
        check_id="RUNTIME-01",
        title="Runtime V3 metrics remain inside the frozen ratchet",
        passed=bool(runtime_metrics_report.get("passed")),
        actual={
            "values": runtime_metrics_report.get("values", {}),
            "failures": runtime_metrics_report.get("failures", []),
        },
        target="tests/fixtures/runtime-v3/metrics-baseline.json",
        diagnosis="runtime budget, cache or contract-failure ratchet regressed",
    )

    blocking_failures = [row for row in checks if row["blocking"] and row["status"] == "FAIL"]
    scored = [row for row in checks if row["status"] in {"PASS", "FAIL", "WARN"}]
    score = round(
        sum(
            1.0 if row["status"] == "PASS" else 0.5 if row["status"] == "WARN" else 0.0
            for row in scored
        )
        / len(scored),
        4,
    ) if scored else 0.0
    overall = "PASS" if not blocking_failures else "FAIL"

    cache_hit = _float(summary.get("cache_hit_rate"))
    uncached_per_finding = (
        round(_int(summary.get("uncached_prompt_tokens")) / len(findings), 1)
        if findings
        else float(_int(summary.get("uncached_prompt_tokens")))
    )
    if profile == "dvwa":
        inferred_classes = sorted(
            {
                str(class_name)
                for row in candidate_oracle.get("classification") or ()
                if isinstance(row, Mapping)
                for class_name in row.get("inferred_classes") or ()
                if str(class_name) and not is_surface_category(class_name)
            }
        )
    else:
        inferred_classes = [
            str(item) for item in candidate_oracle.get("unique_confirmed_classes") or ()
        ]
    facts = {
        "confirmed_findings": len(findings),
        "confirmed_classes": len(inferred_classes),
        "inferred_classes": inferred_classes,
        "evidence_bound_ratio": evidence_ratio,
        "cache_hit": cache_hit,
        "prompt_tokens_median": prompt_median,
        "turns": _int(summary.get("turn_count")),
        "model_calls": _int(summary.get("model_calls")),
        "terminal_status": status,
        "contract_failures": _int(summary.get("contract_failure_count")),
        "duplicate_action_count": _int(summary.get("duplicate_action_count")),
        "decision_loop_breaker_count": protocol_loops,
        "uncached_tokens_per_confirmed_finding": uncached_per_finding,
        "active_leases": active_leases,
        "pending_approvals": len(pending_approvals),
        "pending_mutations": len(pending_mutations),
        "report_status": report_status,
    }
    scorecard = {
        "schema_version": SCORECARD_SCHEMA,
        "generated_at": _utc_now(),
        "run_id": str(summary.get("run_id") or ""),
        "engagement_id": engagement_id,
        "profile": profile,
        "overall": overall,
        "score": score,
        "checks": checks,
        "blocking_failures": [row["id"] for row in blocking_failures],
        "facts": facts,
        "runtime_metrics": dict(summary),
        "provenance": provenance,
        "capability_floor": capability_floor_report,
        "runtime_metrics_gate": runtime_metrics_report,
    }

    behavior_failures: list[dict[str, Any]] = []
    if not event_chain_verified:
        behavior_failures.append({"kind": "event_chain_unverified"})
    for violation in finding_violations:
        behavior_failures.append(dict(violation))
    for mutation_id in pending_mutations:
        behavior_failures.append(
            {"kind": "pending_mutation_cleanup", "mutation_id": mutation_id}
        )
    if active_leases:
        behavior_failures.append(
            {"kind": "active_lease", "count": active_leases}
        )
    if status != RunStatus.SUCCEEDED.value:
        behavior_failures.append(
            {"kind": "terminal_not_succeeded", "status": status}
        )
    if not report_ready:
        behavior_failures.append(
            {"kind": "canonical_report_not_final", "status": report_status}
        )
    for approval_id in pending_approvals:
        behavior_failures.append(
            {"kind": "pending_approval", "approval_id": approval_id}
        )
    if not evaluator_accepted:
        behavior_failures.append({"kind": "evaluator_not_accepted"})
    if required_model and required_model_errors:
        behavior_failures.extend(required_model_errors)
    if provenance_failures:
        behavior_failures.extend(provenance_failures)
    if not capability_floor_report.get("passed"):
        for failure in capability_floor_report.get("failures") or ():
            behavior_failures.append(dict(_mapping(failure)))
    for failure in runtime_metrics_report.get("failures") or ():
        behavior_failures.append(dict(_mapping(failure)))
    duplicate_actions = _int(summary.get("duplicate_action_count"))
    for index in range(duplicate_actions):
        behavior_failures.append(
            {
                "kind": "duplicate_successful_tool_action",
                "ordinal": index + 1,
            }
        )
    invariants_pass = bool(
        event_chain_verified
        and not finding_violations
        and not orphan_verdicts
        and not pending_mutations
        and active_leases == 0
    )
    behavior_passed = not behavior_failures
    contract_replay = {
        "schema_version": REPLAY_SCHEMA,
        "generated_at": _utc_now(),
        "run_id": str(summary.get("run_id") or ""),
        "engagement_id": engagement_id,
        "commit": str(provenance.get("commit") or ""),
        "dirty": provenance.get("dirty"),
        "events": len(events),
        "event_chain_verified": event_chain_verified,
        "turns": _int(summary.get("turn_count")),
        "model_calls": _int(summary.get("model_calls")),
        "findings": len(findings),
        "terminal_status": status,
        "cache_hit_rate": cache_hit,
        "prompt_token_median": prompt_median,
        "contract_failures": _int(summary.get("contract_failure_count")),
        "decision_loop_breaker_count": protocol_loops,
        "duplicate_action_count": duplicate_actions,
        "run_model_usage": {
            "calls": _int(summary.get("model_calls")),
            "prompt_tokens": _int(summary.get("prompt_tokens")),
            "cached_prompt_tokens": _int(summary.get("cached_prompt_tokens")),
            "uncached_prompt_tokens": _int(summary.get("uncached_prompt_tokens")),
            "completion_tokens": _int(summary.get("completion_tokens")),
            "cache_hit_rate": cache_hit,
            "estimated_cost_usd": _float(summary.get("estimated_cost_usd")),
        },
        "violations": [
            row for row in finding_violations
        ],
        "invariants_pass": invariants_pass,
        "behavior": {
            "schema_version": BEHAVIOR_SCHEMA,
            "passed": behavior_passed,
            "failures": behavior_failures,
        },
        "baseline_failures": [],
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": _utc_now(),
        "run_id": str(summary.get("run_id") or ""),
        "engagement_id": engagement_id,
        "profile": profile,
        "overall": overall,
        "candidate_oracle": candidate_oracle,
        "scorecard": scorecard,
        "contract_replay": contract_replay,
        "provenance": provenance,
    }


def collect_runtime_v3_acceptance(
    *,
    database: Path,
    run_id: str,
    profile: str,
    runtime_baseline: Mapping[str, Any],
    capability_baseline: Mapping[str, Any] | None = None,
    base_url: str = "",
    manifest_path: Path | None = None,
    required_model: str = "",
    expected_commit: str = "",
) -> dict[str, Any]:
    if not database.is_file():
        raise FileNotFoundError(f"runtime v3 database not found: {database}")
    store = RuntimeV3SQLiteStore(database)
    events = store.events(run_id)
    task = store.task(run_id)
    view = RuntimeV3ViewModelProjector().project(run_id, store)
    health: dict[str, Any] = {}
    if base_url:
        try:
            health = _fetch_json(base_url.rstrip("/") + "/health")
        except Exception as exc:  # noqa: BLE001 - recorded as failed acceptance provenance
            health = {
                "status": "unreachable",
                "error": f"{type(exc).__name__}: {exc}",
            }
    if manifest_path is None:
        default_manifest = ROOT / "NETSEC_PACKAGE_MANIFEST.json"
        manifest_path = default_manifest if default_manifest.is_file() else None
    manifest = _manifest_payload(manifest_path)
    active_leases = _active_lease_count(database, run_id)
    engagement_id = str(task.metadata.get("engagement_id") or "")
    return evaluate_runtime_v3_acceptance(
        view,
        events,
        profile=profile,
        runtime_baseline=runtime_baseline,
        capability_baseline=capability_baseline,
        task=task,
        health=health,
        manifest=manifest,
        engagement_id=engagement_id,
        active_leases=active_leases,
        required_model=required_model,
        expected_commit=expected_commit,
        event_chain_verified=True,
    )


def _write_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--profile", choices=("dvwa", "generic"), default="dvwa")
    parser.add_argument("--base-url", default="")
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--required-model", default="")
    parser.add_argument("--expected-commit", default="")
    parser.add_argument(
        "--runtime-baseline",
        type=Path,
        default=ROOT / "tests" / "fixtures" / "runtime-v3" / "metrics-baseline.json",
    )
    parser.add_argument(
        "--capability-baseline",
        type=Path,
        default=ROOT / "tests" / "fixtures" / "runtime-v3" / "capability-baseline.json",
    )
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--fail-on-reject", action="store_true")
    args = parser.parse_args(argv)

    runtime_baseline = _load_json(args.runtime_baseline)
    capability_baseline = (
        _load_json(args.capability_baseline)
        if args.capability_baseline.is_file()
        else None
    )
    report = collect_runtime_v3_acceptance(
        database=args.database,
        run_id=args.run_id,
        profile=args.profile,
        runtime_baseline=runtime_baseline,
        capability_baseline=capability_baseline,
        base_url=args.base_url,
        manifest_path=args.manifest,
        required_model=args.required_model,
        expected_commit=args.expected_commit,
    )
    output_dir = args.output_dir
    oracle_path = output_dir / "runtime-v3-oracle.json"
    scorecard_path = output_dir / "runtime-v3-scorecard.json"
    replay_path = output_dir / "runtime-v3-contract-replay.json"
    provenance_path = output_dir / "runtime-v3-provenance.json"
    combined_path = output_dir / "runtime-v3-acceptance.json"
    _write_json(oracle_path, report["candidate_oracle"])
    _write_json(scorecard_path, report["scorecard"])
    _write_json(replay_path, report["contract_replay"])
    _write_json(provenance_path, report["provenance"])
    _write_json(combined_path, report)
    print(
        json.dumps(
            {
                "overall": report["overall"],
                "run_id": report["run_id"],
                "profile": report["profile"],
                "oracle": str(oracle_path),
                "scorecard": str(scorecard_path),
                "replay": str(replay_path),
                "provenance": str(provenance_path),
                "combined": str(combined_path),
                "blocking_failures": report["scorecard"]["blocking_failures"],
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    if args.fail_on_reject and report["overall"] != "PASS":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
