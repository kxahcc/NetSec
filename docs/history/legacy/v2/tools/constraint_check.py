"""Check the two lists from review 12 §5 at the end of every wave (C53).

The review names what may never be lost and what must disappear, in prose.  A prose list
that is only read is a list that quietly stops being true -- the failure it exists to
prevent is a refactor that drops the task/lease/recovery machinery while looking green.

This turns both lists into an executable check:

* every **asset** must still be present (a module, a symbol, or a subsystem file);
* every **thing that must disappear** must still be absent (delegating to the guards that
  already pin it, so there is one rule per fact).

Run it at the end of a wave (and before a run):

    python docs/history/legacy/v2/tools/constraint_check.py            # from the repo root
    python docs/history/legacy/v2/tools/constraint_check.py --quiet

Exit code 1 means an asset was lost or a legacy path came back.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO_ROOT = next(
    path
    for path in Path(__file__).resolve().parents
    if (path / "pyproject.toml").is_file() and (path / "services").is_dir()
)
PACKAGE = REPO_ROOT / "services" / "api" / "netsec_control_plane"

#: 评审 12 §5「不可动摇的资产」: (name, [(path, optional symbol), ...]).
ASSETS: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = (
    ("工件与哈希", (("agent/storage/evidence.py", ""), ("services/api/netsec_control_plane/artifact_reader.py", ""))),
    ("工具执行器与策略", (("agent/core/executor.py", "class ToolExecutor"), ("agent/core/policy.py", "class PolicyEngine"))),
    ("任务/租约/池/看门狗", (("tests/fixtures/netsec_legacy_v2_runtime/agent_worker_daemon.py", "class AgentWorkerDaemon"),)),
    ("checkpoint 与续跑", (("services/api/netsec_control_plane/recovery.py", ""), ("services/api/netsec_control_plane/agent_actions.py", "host_resume"))),
    ("判定台账与举证责任", (("services/api/netsec_control_plane/judgement_ledger.py", "class JudgementLedger"), ("services/api/netsec_control_plane/evidence_standards.py", ""))),
    ("报告写手与导出", (("services/api/netsec_control_plane/report_builder.py", "def build_engagement_report"), ("services/api/netsec_control_plane/report_export.py", "def findings_csv"))),
    ("技能/知识/情报库与批准门", (("services/api/netsec_control_plane/evidence_learning.py", "def suggested_learning_summary"), ("services/api/netsec_control_plane/intel_policy.py", "def can_be_methodology"))),
    ("前端外壳", (("apps/web/src/app/App.tsx", "AppLayout"), ("apps/web/src/app-support.ts", "WORKSPACE_META"))),
)

#: 评审 12 §5「必须消失的」: (name, guard test that pins the absence).
REMOVED: tuple[tuple[str, str], ...] = (
    ("固定 11 段作为放行路径", "tests/guard/test_stage_gates_are_a_reading.py"),
    ("阶段 min 门作为收尾条件", "tests/guard/test_the_depth_gate_is_gone.py"),
    ("节点字段契约作为门", "tests/guard/test_the_depth_gate_is_gone.py"),
    ("按节点的上下文组织（义务工作台之外的旧组织）", "tests/unit/test_obligation_workspace.py"),
    ("散文式历史摘要", "tests/unit/test_obligation_workspace.py"),
    ("按角色组过滤的工具目录", "tests/unit/test_tool_surface_three_layers.py"),
    ("前端旧投影", "tests/guard/test_the_pipeline_panels_are_gone.py"),
    ("多套口径的读数（形状词表两张）", "tests/unit/test_evidence_standards.py"),
)


def _asset_present(path: str, symbol: str) -> tuple[bool, str]:
    target = REPO_ROOT / path
    if not target.is_file():
        return False, f"missing file {path}"
    if symbol and symbol not in target.read_text(encoding="utf-8", errors="ignore"):
        return False, f"{path} no longer contains {symbol}"
    return True, ""


def _guard_passes(test_path: str) -> tuple[bool, str]:
    target = REPO_ROOT / test_path
    if not target.is_file():
        return False, f"guard {test_path} is gone"
    # This check is also run from inside a pytest session by
    # ``tests/guard/test_the_two_constraint_lists_are_checked.py``, and the project's
    # ``addopts`` pin every session to one ``--basetemp=.tmp/pytest``.  Two sessions sharing
    # that directory fight over it -- on Windows the outer session holds handles into it, so
    # the nested cleanup leaves a half-removed tree and the non-vacuity fixtures error ("1
    # passed, 1 error", seen 2026-09-21).  The default OS temp root is not an option either:
    # listing ``%TEMP%/pytest-of-<user>`` raises WinError 5 here.  The nested run therefore
    # gets a basetemp of its own under the repo's gitignored ``.tmp``.
    nested_basetemp = REPO_ROOT / ".tmp" / "pytest-constraint"
    completed = subprocess.run(  # noqa: S603 - fixed argv
        [
            sys.executable,
            "-m",
            "pytest",
            test_path,
            "-q",
            "-p",
            "no:cacheprovider",
            "-o",
            "addopts=",
            "--basetemp",
            str(nested_basetemp),
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        # The guards print Chinese, and this check also runs on a Windows box whose locale
        # encoding is not UTF-8: decode explicitly, or the reader thread dies and a passing
        # guard is reported as a failure with no output.
        encoding="utf-8",
        errors="replace",
        timeout=600,
        check=False,
    )
    if completed.returncode == 0:
        return True, ""
    tail = (completed.stdout or completed.stderr or "").strip().splitlines()[-3:]
    return False, " | ".join(tail)[:240]


def main() -> int:
    quiet = "--quiet" in sys.argv[1:]
    failures: list[str] = []
    if not quiet:
        print("== 不可动摇的资产（任何改造都不许丢）")
    for name, probes in ASSETS:
        problems = [detail for path, symbol in probes for ok, detail in [_asset_present(path, symbol)] if not ok]
        if problems:
            failures.append(f"asset lost: {name} ({'; '.join(problems)})")
            print(f"  FAIL {name}: {'; '.join(problems)}")
        elif not quiet:
            print(f"  ok   {name}")
    if not quiet:
        print("== 必须消失的（否则永远是两套系统）")
    seen_guards: dict[str, tuple[bool, str]] = {}
    for name, guard in REMOVED:
        if guard not in seen_guards:
            seen_guards[guard] = _guard_passes(guard)
        ok, detail = seen_guards[guard]
        if not ok:
            failures.append(f"legacy path came back: {name} ({detail})")
            print(f"  FAIL {name}: {detail}")
        elif not quiet:
            print(f"  ok   {name}")
    print(f"assets={len(ASSETS)} removed={len(REMOVED)} failures={len(failures)}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
