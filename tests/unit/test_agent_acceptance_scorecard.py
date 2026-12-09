from __future__ import annotations

import importlib.util
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "agent_acceptance_scorecard",
    ROOT / "scripts" / "agent_acceptance_scorecard.py",
)
assert SPEC and SPEC.loader
scorecard = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(scorecard)


def test_duplicate_tool_metric_uses_fingerprints_and_ignores_unknown_identity() -> None:
    events = [
        {
            "event_type": "host.tool_batch.completed",
            "payload": {
                "recent_results": [
                    {
                        "call_id": "a",
                        "tool_id": "curl_http_probe",
                        "status": "success",
                        "argument_fingerprint": "same",
                    },
                    {
                        "call_id": "b",
                        "tool_id": "curl_http_probe",
                        "status": "success",
                        "argument_fingerprint": "same",
                    },
                    {
                        "call_id": "c",
                        "tool_id": "curl_http_probe",
                        "status": "success",
                        "argument_fingerprint": "different",
                    },
                    {
                        "call_id": "d",
                        "tool_id": "curl_http_probe",
                        "status": "success",
                        "request_arguments": {},
                    },
                ]
            },
        }
    ]

    stats = scorecard._event_tool_stats(events)

    assert stats["calls"] == 4
    assert stats["identified_calls"] == 3
    assert stats["unknown_identity_calls"] == 1
    assert stats["duplicate_calls"] == 1
    assert stats["duplicate_ratio"] == 1 / 3


def test_dvwa_finding_floor_matches_release_capability_baseline() -> None:
    baseline = json.loads(
        (ROOT / "docs" / "gates" / "release-capability-baseline.json").read_text(
            encoding="utf-8-sig"
        )
    )
    release_floor = baseline["policy"]["confirmed_findings_floor"]

    assert scorecard._profile_thresholds("dvwa")["min_confirmed_findings"] == (
        release_floor
    )


def test_scorecard_waits_for_report_writer_before_sampling(monkeypatch) -> None:
    responses = iter(
        [
            {
                "tasks": [
                    {
                        "task_id": "report-1",
                        "agent_role": "report_writer",
                        "status": "running",
                    }
                ]
            },
            {
                "tasks": [
                    {
                        "task_id": "report-1",
                        "agent_role": "report_writer",
                        "status": "completed",
                    }
                ]
            },
        ]
    )
    monkeypatch.setattr(
        scorecard,
        "_fetch_json",
        lambda _base, _path: (next(responses), 1.0),
    )
    monkeypatch.setattr(scorecard.time, "sleep", lambda _seconds: None)

    result = scorecard.wait_for_report_writer(
        "eng-scorecard",
        base_url="http://target.test",
        timeout_seconds=5,
        poll_seconds=0.01,
    )

    assert result["active_report_writer_tasks"] == []


def test_scorecard_persists_json_and_markdown_artifacts(monkeypatch, tmp_path) -> None:
    scorecard_payload = {
        "schema_version": "netsec.agent_acceptance_scorecard/2",
        "engagement_id": "eng-artifacts",
        "profile": "generic",
        "report_id": "report-artifacts",
        "generated_at": "2026-11-18T00:00:00+00:00",
        "overall": "PASS",
        "score": 1.0,
        "dimensions": [],
        "checks": [],
        "facts": {"provenance": {}},
    }
    monkeypatch.setattr(
        scorecard,
        "collect_scorecard",
        lambda *_args, **_kwargs: scorecard_payload,
    )
    json_path = tmp_path / "scorecard.json"
    markdown_path = tmp_path / "scorecard.md"

    exit_code = scorecard.main(
        [
            "eng-artifacts",
            "--no-wait-report",
            "--json",
            "--write-json",
            str(json_path),
            "--write-markdown",
            str(markdown_path),
            "--profile",
            "generic",
        ]
    )

    assert exit_code == 0
    assert json.loads(json_path.read_text(encoding="utf-8")) == scorecard_payload
    assert markdown_path.read_text(encoding="utf-8").startswith(
        "# Agent 验收评分卡 eng-artifacts"
    )


def test_provenance_binds_build_and_host_model_identity() -> None:
    provenance = scorecard._acceptance_provenance(
        {
            "schema_version": "netsec.control_plane_health/2",
            "build": {
                "schema_version": "netsec.control_plane_build/1",
                "commit": "a" * 40,
                "checkout_head": "a" * 40,
                "build_revision": "aaaaaaaaaaaa",
                "started_at": "2026-11-18T00:00:00+00:00",
                "dirty": False,
                "dirty_file_count": 0,
                "source": "environment",
            },
        },
        {
            "model_provider": {
                "provider": "deepseek_official",
                "backend": "litellm",
                "model": "deepseek-flash",
            },
            "role_profiles": [
                {
                    "role": "host_pentest",
                    "provider": "deepseek_official",
                    "backend": "litellm",
                    "model": "deepseek-flash",
                    "context_window_tokens": 1_000_000,
                    "max_context_tokens": 900_000,
                }
            ],
        },
    )

    assert provenance["build"]["commit"] == "a" * 40
    assert provenance["build"]["dirty"] is False
    assert provenance["model"]["provider"] == "deepseek_official"
    assert provenance["model"]["model"] == "deepseek-flash"
    assert provenance["model"]["host_role"]["max_context_tokens"] == 900_000


def test_provenance_prefers_the_run_time_build_over_a_restarted_service() -> None:
    provenance = scorecard._acceptance_provenance(
        {
            "build_revision": "current",
            "build": {
                "commit": "b" * 40,
                "checkout_head": "b" * 40,
                "dirty": False,
                "source": "environment",
            },
        },
        {
            "model_provider": {"provider": "deepseek_official", "model": "deepseek-flash"},
            "role_profiles": [],
        },
        {
            "state": {
                "budget": {
                    "runtime_build": {
                        "commit": "a" * 40,
                        "checkout_head": "a" * 40,
                        "dirty": False,
                        "source": "environment",
                    },
                    "runtime_model": {
                        "primary": {
                            "provider": "deepseek_official",
                            "backend": "litellm",
                            "model": "deepseek-flash",
                        }
                    },
                }
            }
        },
    )

    assert provenance["build"]["commit"] == "a" * 40
    assert provenance["control_plane_build"]["commit"] == "b" * 40
    assert provenance["run_bound_to_host_state"] is True
    assert provenance["run_build_matches_control_plane"] is False


def test_scorecard_blocks_a_dirty_or_unbound_build() -> None:
    state = scorecard.HostTargetLoopState(
        engagement_id="eng-scorecard-provenance",
        host_run_id="host-scorecard-provenance",
        target="http://target.test/",
        scope_snapshot_id="scope-1",
        terminal_status="finished",
    )
    report = {
        "is_partial": False,
        "is_source_current": True,
        "sections": [],
        "metrics": {"workspace_completion_ready": True},
    }
    provenance = {
        "build": {"commit": "a" * 40, "dirty": True},
        "model": {"provider": "deepseek_official", "model": "deepseek-flash"},
    }

    result = scorecard.evaluate_scorecard(
        report,
        host_runs=[{"run_id": "host-scorecard-provenance", "status": "succeeded"}],
        host_state=state.model_dump(mode="json"),
        events=[],
        runtime={},
        provenance=provenance,
    )

    rule = next(row for row in result["checks"] if row["id"] == "A04")
    assert rule["status"] == "FAIL"
    assert rule["blocking"] is True
    assert result["facts"]["provenance"] == provenance

    clean = scorecard.evaluate_scorecard(
        report,
        host_runs=[{"run_id": "host-scorecard-provenance", "status": "succeeded"}],
        host_state=state.model_dump(mode="json"),
        events=[],
        runtime={},
        provenance={
            "build": {"commit": "a" * 40, "dirty": False},
            "model": {
                "provider": "deepseek_official",
                "model": "deepseek-flash",
            },
        },
    )
    clean_rule = next(row for row in clean["checks"] if row["id"] == "A04")
    assert clean_rule["status"] == "PASS"


def test_report_pending_and_blocked_are_lifecycle_failures() -> None:
    state = scorecard.HostTargetLoopState(
        engagement_id="eng-scorecard-report",
        host_run_id="host-scorecard-report",
        target="http://target.test/",
        terminal_status="finished",
    )
    report = {
        "is_partial": False,
        "is_source_current": True,
        "sections": [],
        "metrics": {"workspace_completion_ready": True},
    }

    result = scorecard.evaluate_scorecard(
        report,
        host_runs=[{"run_id": "host-scorecard-report", "status": "succeeded"}],
        host_state=state.model_dump(mode="json"),
        events=[],
        runtime={
            "metrics": {
                "active_task_count": 0,
                "active_lease_count": 0,
                "report_pending": True,
                "report_writer_blocked_count": 1,
            }
        },
        profile="generic",
    )
    checks = {row["id"]: row for row in result["checks"]}

    assert checks["C07"]["status"] == "FAIL"
    assert checks["C08"]["status"] == "FAIL"


def test_tool_metric_accepts_runtime_tool_calls_and_deduplicates_call_ids() -> None:
    event = {
        "event_type": "agent_runtime.tool_call_completed",
        "payload": {
            "tool_call_id": "runtime-1",
            "tool_id": "web_login_form",
            "status": "completed",
            "metadata": {"arguments_preview": {"target": "http://target.test/login"}},
        },
    }

    stats = scorecard._event_tool_stats([event, event])

    assert stats["calls"] == 1
    assert stats["identified_calls"] == 1
    assert stats["duplicate_calls"] == 0


def test_confirmed_findings_take_cvss_from_the_model_authored_report() -> None:
    report = {
        "sections": [
            {
                "section_id": "vulnerability_findings",
                "items": [
                    {"title": "SQLi", "verified": True},
                    {"title": "LFI", "verified": True},
                ],
            }
        ],
        "markdown": (
            "## 漏洞发现\n"
            "### 已确认漏洞\n"
            "#### 1. SQLi\n"
            "- **CVSS 3.1**：8.8（`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`）\n"
            "#### 2. LFI\n"
            "- **CVSS 3.1**：7.5（`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`）\n"
            "### 候选发现与观察\n"
            "#### 3. Candidate\n"
            "- **CVSS 3.1**：未评分\n"
            "## 修复建议汇总\n"
        ),
    }

    findings = scorecard._confirmed_findings(report)

    assert [row["cvss_score"] for row in findings] == [8.8, 7.5]
    assert all(str(row["cvss_vector"]).startswith("CVSS:3.1/") for row in findings)


def test_canonical_host_ledger_overrides_stale_report_metrics() -> None:
    state = scorecard.HostTargetLoopState(
        engagement_id="eng-scorecard-canonical",
        host_run_id="host-scorecard",
        target="http://target.test/",
        hypotheses=[
            {
                "id": "hyp-sqli",
                "claim": "The id input reaches SQL.",
                "claim_class": "sqli",
                "target": "http://target.test/item",
                "method": "GET",
                "parameter": "id",
                "status": "accepted",
                "evidence_refs": ["ev-proof"],
            },
            {
                "id": "hyp-open",
                "claim": "A second mechanism remains open.",
                "claim_class": "xss",
                "target": "http://target.test/comment",
                "method": "POST",
                "parameter": "body",
                "status": "testing",
            },
        ],
        obligations={
            "obligation:hyp-sqli": {
                "id": "obligation:hyp-sqli",
                "source_hypothesis_id": "hyp-sqli",
                "claim_class": "sqli",
                "claim_kind": "finding",
                "target": "http://target.test/item",
                "method": "GET",
                "parameter": "id",
                "status": "accepted",
                "evidence_refs": ["ev-proof"],
                "report_fields": {
                    "title": "SQL injection",
                    "risk_level": "high",
                    "description": "The id input reaches SQL.",
                    "impact": "Database readback is possible.",
                    "poc": "id=payload",
                    "remediation": "Use parameterized queries.",
                },
            }
        },
    )
    report = {
        "lifecycle_status": "draft",
        "sections": [
            {
                "section_id": "summary",
                "items": [
                    {
                        "stage1_asm_completed": True,
                        "stage2_host_started": True,
                    }
                ],
            },
            {
                "section_id": "vulnerability_findings",
                "items": [
                    {"title": f"stale-{index}", "verified": True}
                    for index in range(4)
                ],
            },
        ],
        "metrics": {
            "hypotheses_closed_ratio": 0.0,
            "prompt_tokens": 100,
            "cached_prompt_tokens": 90,
            "input_discovered_count": 1,
            "input_tested_count": 1,
            "endpoint_discovered_count": 1,
            "endpoint_probed_count": 1,
        },
    }

    result = scorecard.evaluate_scorecard(
        report,
        host_runs=[
            {
                "run_id": "host-scorecard",
                "status": "budget_exhausted",
            }
        ],
        host_state=state.model_dump(mode="json"),
        events=[],
        runtime={},
        profile="generic",
    )
    checks = {row["id"]: row for row in result["checks"]}

    assert result["facts"]["confirmed_findings"] == 1
    assert checks["D02"]["actual"] == 0.5
    assert checks["H05"]["actual"] == 1
    assert checks["I01"]["actual"] == 1.0


def test_duplicate_tool_ratio_does_not_pass_without_tool_identity_coverage() -> None:
    events = [
        {
            "event_type": "host.tool_batch.completed",
            "payload": {
                "recent_results": [
                    {
                        "call_id": f"call-{index}",
                        "tool_id": "curl_http_probe",
                        "status": "success",
                    }
                    for index in range(4)
                ]
            },
        }
    ]
    result = scorecard.evaluate_scorecard(
        {
            "sections": [
                {
                    "section_id": "summary",
                    "items": [
                        {
                            "stage1_asm_completed": True,
                            "stage2_host_started": True,
                        }
                    ],
                }
            ],
            "metrics": {},
        },
        host_runs=[{"run_id": "host", "status": "budget_exhausted"}],
        host_state={},
        events=events,
        runtime={},
        profile="generic",
    )
    checks = {row["id"]: row for row in result["checks"]}

    assert checks["J07"]["status"] == "WARN"
    assert checks["J07"]["actual"]["identity_coverage"] == 0.0
    assert "不能作为通过结论" in checks["J07"]["diagnosis"]


def test_successful_truthful_partial_host_is_consistently_reported() -> None:
    state = scorecard.HostTargetLoopState(
        engagement_id="eng-scorecard-partial",
        host_run_id="host-scorecard-partial",
        target="http://target.test/",
        terminal_status="finished",
        budget={
            "settlement_model_partial_finish": True,
            "coverage_disposition": "partial_after_model_finish",
        },
    )
    report = {
        "is_partial": True,
        "sections": [
            {
                "section_id": "summary",
                "items": [
                    {
                        "stage1_asm_completed": True,
                        "stage2_host_started": True,
                    }
                ],
            }
        ],
        "metrics": {
            "workspace_completion_ready": False,
            "workspace_completion_blocker_count": 3,
        },
    }

    result = scorecard.evaluate_scorecard(
        report,
        host_runs=[{"run_id": "host-scorecard-partial", "status": "succeeded"}],
        host_state=state.model_dump(mode="json"),
        events=[],
        runtime={"metrics": {"active_task_count": 0, "active_lease_count": 0}},
        profile="generic",
    )
    checks = {row["id"]: row for row in result["checks"]}

    assert checks["C06"]["status"] == "PASS"
    assert checks["C06"]["actual"]["truthful_partial"] is True
    assert checks["C06"]["actual"]["report_partial"] is True


def test_tool_metric_reads_compact_request_argument_previews() -> None:
    events = [
        {
            "event_type": "host.tool_batch.completed",
            "payload": {
                "recent_results": [
                    {
                        "call_id": f"call-{index}",
                        "tool_id": "curl_http_probe",
                        "status": "success",
                        "request_arguments_preview": json.dumps(
                            {
                                "method": "GET",
                                "url": f"http://target.test/item?id={index}",
                            }
                        ),
                    }
                    for index in range(4)
                ]
            },
        }
    ]

    stats = scorecard._event_tool_stats(events)

    assert stats["calls"] == 4
    assert stats["identified_calls"] == 4
    assert stats["unknown_identity_calls"] == 0
    assert stats["duplicate_ratio"] == 0.0


def test_explicit_fresh_observation_is_not_counted_as_an_accidental_duplicate() -> None:
    arguments = json.dumps({"url": "http://target.test/item"})
    events = [
        {
            "event_type": "host.tool_batch.completed",
            "payload": {
                "recent_results": [
                    {
                        "call_id": "initial",
                        "tool_id": "curl_http_probe",
                        "status": "success",
                        "request_arguments_preview": arguments,
                    },
                    {
                        "call_id": "refresh",
                        "tool_id": "curl_http_probe",
                        "status": "success",
                        "request_arguments_preview": arguments,
                        "observation_control": {
                            "fresh_observation": True,
                            "reuse_policy": "refresh",
                        },
                    },
                ]
            },
        }
    ]

    stats = scorecard._event_tool_stats(events)

    assert stats["identified_calls"] == 1
    assert stats["intentional_refresh_calls"] == 1
    assert stats["duplicate_calls"] == 0


def test_host_memory_readings_measure_periodic_growth_not_peak() -> None:
    readings = scorecard._host_memory_readings(
        {
            "context_metrics": [
                {
                    "kind": "host_process_memory",
                    "periodic_samples": [
                        {"rss_before_bytes": 500_000_000},
                        {"rss_before_bytes": 560_000_000},
                    ],
                    "final_rss_bytes": 620_000_000,
                    "final_peak_rss_bytes": 1_500_000_000,
                    "malloc_trimmed": True,
                }
            ]
        }
    )

    assert readings["sample_available"] is True
    assert readings["periodic_sample_count"] == 2
    assert readings["rss_growth_bytes"] == 120_000_000
    assert readings["final_peak_rss_bytes"] == 1_500_000_000
    assert readings["malloc_trimmed"] is True
