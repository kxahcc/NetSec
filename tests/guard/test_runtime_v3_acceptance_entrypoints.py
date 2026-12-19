"""Active acceptance and operator entrypoints must not call retired V2 APIs."""

from __future__ import annotations

import re
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]
ACTIVE_SCRIPTS = (
    ROOT / "scripts" / "runtime_v3_acceptance_report.py",
    ROOT / "scripts" / "agent_acceptance_scorecard.py",
    ROOT / "scripts" / "host_contract_replay.py",
    ROOT / "scripts" / "cvebench_eval.py",
    ROOT / "scripts" / "check_dvwa_preflight.ps1",
    ROOT / "scripts" / "watch_dvwa_run.ps1",
)
RETIRED_ENDPOINTS = (
    re.compile(r"/engagements/[^\n\"']*/host-runs\b"),
    re.compile(r"/engagements/[^\n\"']*/agent-runtime\b"),
)


def test_active_acceptance_entrypoints_do_not_call_retired_v2_routes() -> None:
    offenders: list[str] = []
    for path in ACTIVE_SCRIPTS:
        text = path.read_text(encoding="utf-8-sig")
        for pattern in RETIRED_ENDPOINTS:
            for match in pattern.finditer(text):
                offenders.append(
                    f"{path.relative_to(ROOT)}: {match.group(0)}"
                )
    assert not offenders, (
        "active acceptance/operator entrypoints still call retired V2 "
        "endpoints: " + ", ".join(offenders)
    )


def test_live_acceptance_uses_canonical_v3_sqlite_not_legacy_online_collection() -> None:
    acceptance = (
        ROOT / "scripts" / "runtime_v3_acceptance_report.py"
    ).read_text(encoding="utf-8")
    scorecard = (
        ROOT / "scripts" / "agent_acceptance_scorecard.py"
    ).read_text(encoding="utf-8")
    replay = (
        ROOT / "scripts" / "host_contract_replay.py"
    ).read_text(encoding="utf-8")

    assert "RuntimeV3SQLiteStore" in acceptance
    assert "RuntimeV3ViewModelProjector" in acceptance
    assert "netsec_legacy_v2_runtime" not in acceptance
    assert "--scorecard-input" in scorecard
    assert "def collect_scorecard(" not in scorecard
    assert "parser.add_argument(\"--events-json\", required=True)" in replay
    assert "def _fetch_events(" not in replay


def test_operator_harnesses_use_runtime_v3_routes() -> None:
    benchmark = (ROOT / "scripts" / "cvebench_eval.py").read_text(
        encoding="utf-8"
    )
    preflight = (ROOT / "scripts" / "check_dvwa_preflight.ps1").read_text(
        encoding="utf-8"
    )
    watcher = (ROOT / "scripts" / "watch_dvwa_run.ps1").read_text(
        encoding="utf-8"
    )

    assert "/runtime-v3/engagements/" in benchmark
    assert "/runtime-v3/runs/" in benchmark
    assert "/runtime-v3/runs" in preflight
    assert "/runtime-v3/runs" in watcher


def test_operator_owned_kali_profile_runs_without_manual_approval_stalls() -> None:
    payload = yaml.safe_load(
        (ROOT / "configs" / "runtime-v3" / "environment-profiles.yaml").read_text(
            encoding="utf-8-sig"
        )
    )
    profile = payload["profiles"]["kali-full"]

    assert profile["network_policy"] == "operator_trusted"
    assert profile["limits"]["approval_policy"] == "auto"
