"""Acceptance reading pack: one command, every reading an acceptance run produces (F46).

Why this exists: the A-K checklist is a document, and the readings that answer it
live in four different places (the judgement ledger, the summarizers, the report,
and two hand-run stability tools).  Reading a run meant remembering which tool to
run next -- so "did this run actually get better?" was answered from memory.  This
tool prints the machine-readable half of the checklist for one or more runs of the
same scope, plus the cross-run stability comparison, and says "unavailable" where
a reading genuinely cannot be computed from events.

Read-only.  It re-uses the existing readers (`judgement_ledger`, the four
summaries, `run_stability`, `regression_suite`) instead of re-deriving anything,
because a second set of statistics is how two answers to one question appear.

Usage (Kali)::

    .venv/bin/python docs/v2/tools/acceptance_pack.py <engagement> [<engagement> ...] [--case <case_id>]
"""

from __future__ import annotations

import json
import os
import sys
import urllib.request
from collections import Counter
from collections.abc import Mapping
from pathlib import Path
from typing import Any

sys.path.insert(0, "docs/v2/tools")
from audit_run_state import _connect, _events  # noqa: E402

sys.path.insert(0, "services/api")
sys.path.insert(0, "packages/contracts")


class _Event:
    """The shape every reader wants (event_type/payload), from a DB row."""

    def __init__(self, row: dict) -> None:
        self.event_type = str(row.get("type") or "")
        self.payload = row.get("payload") if isinstance(row.get("payload"), dict) else {}
        self.created_at = row.get("at")
        self.actor = str(row.get("actor") or "")


def _body(event: _Event) -> dict:
    """The inner payload: DB rows store the event envelope, readers unwrap it."""

    inner = (event.payload or {}).get("payload")
    return inner if isinstance(inner, dict) else (event.payload or {})


def _cost_and_tokens(events: tuple[_Event, ...]) -> tuple[float, int, int]:
    from netsec_control_plane.costing import estimate_llm_cost

    cost = 0.0
    tokens = 0
    calls = 0
    for event in events:
        if event.event_type != "agent_runtime.model_call_completed":
            continue
        body = _body(event)
        usage = body.get("usage") if isinstance(body.get("usage"), dict) else {}
        prompt = max(0, int(usage.get("prompt_tokens") or 0))
        completion = max(0, int(usage.get("completion_tokens") or 0))
        cached = max(
            0,
            int(usage.get("cached_prompt_tokens") or usage.get("prompt_cache_hit_tokens") or 0),
        )
        calls += 1
        tokens += prompt + completion
        cost += estimate_llm_cost(
            str(body.get("provider") or ""),
            str(body.get("model") or ""),
            prompt,
            completion,
            cached_tokens=cached,
            timestamp=event.created_at,
        )
    return round(cost, 4), tokens, calls


def _run_readings(events: tuple[_Event, ...]) -> dict[str, Any]:
    from netsec_control_plane.artifact_reads import summarize_artifact_reads
    from netsec_control_plane.dialect_reading import summarize_dialect
    from netsec_control_plane.judgement_ledger import ledger_from_events, summarize
    from netsec_control_plane.model_participation import summarize_model_participation
    from netsec_control_plane.platform_limitations import summarize_platform_limitations
    from netsec_control_plane.tool_failure_repair import summarize_tool_failures

    ledger = ledger_from_events(events)
    summary = summarize(ledger)
    cost, tokens, calls = _cost_and_tokens(events)
    accepted_classes = sorted(
        {
            str(record.claim_class).strip()
            for record in ledger.records.values()
            if record.record_type == "judgement"
            and record.claim_kind == "finding"
            and record.status == "accepted"
            and str(record.claim_class or "").strip()
        }
    )
    return {
        "ledger": summary,
        "accepted_classes": accepted_classes,
        "dialect": summarize_dialect(events),
        "tool_failures": summarize_tool_failures(events),
        "artifact_reads": summarize_artifact_reads(events),
        "platform_limitations": summarize_platform_limitations(events),
        "model_participation": summarize_model_participation(events),
        "cost_usd": cost,
        "total_tokens": tokens,
        "model_call_count": calls,
        "event_count": len(events),
        "learning_readable": _learning_readable(events),
    }


def _learning_readable(events: tuple[_Event, ...]) -> str:
    """What the run's distillation did, with the reason F52 added to the event."""

    parts: list[str] = []
    for event in events:
        if event.event_type != "agent_runtime.evidence_learning_distilled":
            continue
        body = _body(event)
        parts.append(
            "added={added} confirmed={confirmed} technologies={techs} "
            "payloads_declared={payloads} unverifiable={unverifiable} gaps={gaps} ({reason})".format(
                added=body.get("added_entries"),
                confirmed=body.get("confirmed_finding_count", "?"),
                techs=body.get("technology_count", "?"),
                payloads=body.get("payloads_declared_from_model", "?"),
                unverifiable=body.get("payloads_unverifiable", "?"),
                gaps=body.get("payload_extraction_gaps") or "[]",
                reason=body.get("reason") or "no reason recorded (pre-F52 event)",
            )
        )
    return "; ".join(parts) if parts else "no distillation recorded"


def _print_run(engagement_id: str, readings: dict[str, Any]) -> None:
    ledger = readings["ledger"]
    dialect = readings["dialect"]
    failures = readings["tool_failures"]
    reads = readings["artifact_reads"]
    limits = readings["platform_limitations"]
    participation = readings["model_participation"]
    print(f"\n== {engagement_id}")
    print(
        "  D1 判定/接受   "
        f"claims={ledger.get('claim_count', 0)} "
        f"judged={ledger.get('judgement_record_count', ledger.get('claim_count', 0))} "
        f"accepted_findings={ledger.get('accepted_finding_claim_count', 0)} "
        f"classes={readings['accepted_classes'] or '[]'}"
    )
    print(
        "  D4/D5 通道（claim 口径；self_audit 的 channel_* 行是 channel 口径）"
        f"registrations={ledger.get('registration_claim_count', 0)} "
        f"registered_unjudged={ledger.get('registered_unjudged_claim_count', 0)} "
        f"unclassified={ledger.get('registered_unclassified_claim_count', 0)}"
    )
    print(
        "  I2 报告↔台账   "
        "见 self_audit 的 report_ledger 行（工具只读事件，不重建报告）"
    )
    print(
        "  D6 方言        "
        f"rows={dialect['dialect_rows_seen']} illegal={dialect['dialect_rows_illegal']} "
        f"normalization={dialect['dialect_normalization_rate']}"
    )
    class_values = dialect.get("dialect_class_values") or {}
    if class_values:
        # The key rate above answers "did the model use our keys"; this answers "did it use
        # our classes" -- the two were one number before, and it read as the wrong one.
        print(
            "  D6 类名（值）  "
            f"known={class_values.get('known', 0)} alias={class_values.get('alias', 0)} "
            f"surface={class_values.get('surface', 0)} custom={class_values.get('custom', 0)} "
            f"missing={class_values.get('missing', 0)} "
            f"n/a={class_values.get('not_applicable', 0)}"
        )
        custom_tokens = {
            token: counts.get("custom", 0)
            for token, counts in (dialect.get("dialect_class_canonical_tokens") or {}).items()
            if counts.get("custom")
        }
        if custom_tokens:
            print(f"  D6 自创类名    {custom_tokens}")
    print(
        "  B1/B9 工具     "
        f"failures={failures['tool_failure_count']} repaired={failures['tool_failure_repaired_count']} "
        f"repeated={failures['tool_failure_repeated_count']} no_retry={failures['tool_failure_no_retry_count']} "
        f"suppressed={failures['tool_failure_suppressed_count']}"
    )
    print(
        "  D2/B10 资源读  "
        f"reads={reads['artifact_read_count']} resolved={reads['artifact_read_resolved_count']} "
        f"ratio={reads['artifact_read_resolvable_ratio']} by_form={reads['artifact_read_by_form']}"
    )
    print(
        "  B10 模型参与   "
        f"decisions={participation['model_route_decision_count']} "
        f"present={participation['model_proposal_present_count']} "
        f"absent={participation['model_proposal_absent_count']} "
        f"unattributed={participation.get('model_proposal_unattributed_count', 0)} "
        f"illegal={participation['model_proposal_illegal_count']} "
        f"recovered={participation['model_proposal_recovered_count']}"
    )
    for note in participation.get("model_participation_unattributed") or ():
        print("                 " + str(note))
    print(
        "  F27 被限制     "
        f"total={limits['platform_limitation_total']} counts={limits['platform_limitation_counts']}"
    )
    print(
        "  C4 成本/规模   "
        f"cost_usd={readings['cost_usd']} tokens={readings['total_tokens']} "
        f"model_calls={readings['model_call_count']} events={readings['event_count']}"
    )
    # F52: a distillation that added nothing now carries why.  Printing it here is
    # the difference between "learning found nothing" and "learning is broken".
    print("  B4 经验沉淀    " + readings.get("learning_readable", "no distillation recorded"))


def _print_stability(conn, engagement_ids: list[str]) -> None:
    from netsec_control_plane.run_stability import compare_runs

    if len(engagement_ids) < 2:
        print("\n稳定性：只给了一场 run，无法比较（同目标需要 ≥2 场）。")
        return
    events = {engagement_id: tuple(_Event(row) for row in _events(conn, engagement_id)) for engagement_id in engagement_ids}
    print("\n== 跨 run 稳定性（同 scope 才可比；不同 scope 会明确说明不可比）")
    for left, right in zip(engagement_ids, engagement_ids[1:]):
        report = compare_runs(events[left], events[right], label_a=left, label_b=right)
        print(
            f"  {left} vs {right}: comparable={report['comparable']} "
            f"stable_units={report['stable_unit_count']} "
            f"changed={len(report['changed_verdicts'])} "
            f"only_a={len(report['only_in_a'])} only_b={len(report['only_in_b'])} "
            f"accepted A={report['accepted_total_a']} B={report['accepted_total_b']} "
            f"identity_complete={report['unit_identity_complete']}"
        )
        print(
            f"    accepted classes: shared={report['accepted_classes_shared']} "
            f"only_a={report['accepted_classes_only_in_a']} "
            f"only_b={report['accepted_classes_only_in_b']}"
        )
        for reason in report["not_comparable_reasons"]:
            print(f"    - {reason}")


def _print_case(conn, engagement_id: str, case_id: str) -> None:
    from netsec_control_plane.regression_suite import evaluate_regression_case, load_regression_suite

    cases = load_regression_suite("tests/fixtures/regression-suite.yaml")
    case = next((item for item in cases if item.case_id == case_id), None)
    if case is None:
        print(f"\ncase {case_id}: 不在回归清单里（可用 case_id：{[c.case_id for c in cases]}）")
        return
    events = tuple(_Event(row) for row in _events(conn, engagement_id))
    result = evaluate_regression_case(events, case)
    print(
        f"\n== 回归用例 {case_id} @ {engagement_id}: passed={result['passed']} "
        f"found={result['found']} missing={result['missing']} "
        f"cost_usd={result['cost_usd']} tokens={result['total_tokens']} "
        f"verdict_source={result['verdict_source']}"
    )
    if result["text_mentions"] and not result["found"]:
        print(f"   （诊断）散文提到过这些类名，但台账没有接受：{result['text_mentions']}")
    if result["accepted_without_target"]:
        print(f"   （诊断）被接受但绑不上目标：{result['accepted_without_target']}")


def _print_retention() -> None:
    """F59: is disk actually being managed?

    The retention pass records itself in ``runtime/state/governance-audit.jsonl``
    and nowhere else, so "is disk governed, and what would be deleted?" was only
    answerable by opening that file.  This prints the last record: dry-run or not,
    when it last ran, and how much it found to remove.
    """

    path = Path("runtime/state/governance-audit.jsonl")
    if not path.exists():
        print("\n== 保留策略：无记录（runtime/state/governance-audit.jsonl 不存在）")
        return
    last = ""
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if '"retention.cleaned"' in line:
                last = line
    if not last:
        print("\n== 保留策略：从未记录（没有 retention.cleaned）")
        return
    try:
        payload = json.loads(last).get("payload") or {}
    except ValueError:
        print("\n== 保留策略：最后一条记录无法解析")
        return
    print(
        "\n== 保留策略：dry_run={dry} 上次运行={at} 可清理={count} 文件 {bytes}（TTL 产物 {a}d / 备份 {b}d）"
        "；dry_run=True 表示只报告不删除，开关是环境变量 NETSEC_AUTO_RETENTION".format(
            dry=payload.get("dry_run"),
            at=str(payload.get("ran_at") or "")[:19],
            count=payload.get("removed_count"),
            bytes=payload.get("removed_bytes"),
            a=payload.get("artifacts_ttl_days"),
            b=payload.get("backups_ttl_days"),
        )
    )


#: Acceptance-checklist rows that are already published by the report endpoint --
#: this prints them instead of re-deriving anything (one reading, one source).
_CHECKLIST_METRIC_KEYS: tuple[tuple[str, str], ...] = (
    # E2/E3 name three populations, and printing one of each pair made "0" read as
    # "nothing was covered" when it meant "nothing was left uncovered": measured
    # 2026-09-19, the operator read "E2 端点覆盖 0" next to "the endpoints exist" and
    # reasonably called it a contradiction.  Both sides of each pair are printed.
    ("E2 端点发现", "endpoint_discovered_count"),
    ("E2 端点已探测", "endpoint_probed_count"),
    ("E2 端点未探测", "endpoint_unprobed_count"),
    ("E3 输入点发现", "input_discovered_count"),
    ("E3 输入点已测", "input_tested_count"),
    ("E3 输入点未测", "input_untested_count"),
    ("E3 未测原因", "input_untested_reason"),
    # F74: the label used to say "有全覆盖结论的类数" while the metric is the
    # *total* number of classes with units.  The count of classes that actually
    # have an accepted claim is a different key, and both are printed.
    ("E4 无任何 claim 的类", "class_coverage_without_any_claim"),
    ("E4 有接受 claim 的类", "class_coverage_with_accepted_claim"),
    ("E4 有单元的类总数", "class_coverage_class_count"),
    # F74: these families have three different populations and the labels used
    # to hide that.  A *claim* is one judgement record (channel × class ×
    # evidence), a *channel* is one opened channel, and a *row* is one deduped
    # line in the report.  r22 read "候选 0 / 确认 2 / 台账接受 35" side by side
    # and looked self-contradictory; every number was right and every label was
    # vague.  Print the scope in the label and never subtract across them.
    ("F1 候选行数（报告）", "candidate_finding_count"),
    ("F1 未定级行数（报告）", "unrated_row_count"),
    ("F1 候选通道数（引擎）", "channel_level_candidate_count"),
    ("F1 去重后类别数", "deduped_category_count"),
    ("F2 确认行数（报告）", "confirmed_finding_count"),
    ("F2 确认通道数（引擎）", "channel_level_confirmed_count"),
    ("F3 降级行数", "downgraded_finding_count"),
    ("F5 观测行数", "observation_row_count"),
    ("G4 导出一致", "export_consistent"),
    ("G5 报告↔台账一致", "report_ledger_consistent"),
    ("G6 台账接受 claim 数", "judgement_ledger_accepted_claim_count"),
)


def _print_checklist(engagement_id: str, events: tuple[_Event, ...] = ()) -> None:
    """Print the checklist rows the report already publishes (F63).

    The A–K checklist is what an acceptance run is read against, and about a third
    of it had no reading in any tool: some of those numbers were already in the
    report's metrics and simply never printed.  This is a *reader*, not a second
    statistic: whatever the report does not publish stays "not published".
    """

    url = f"http://127.0.0.1:8000/engagements/{engagement_id}/report?view=live"
    try:
        with urllib.request.urlopen(url, timeout=60) as response:
            payload = json.loads(response.read().decode("utf-8"))
            metrics = payload.get("metrics") or {}
    except Exception as exc:  # noqa: BLE001 - the pack must survive a stopped plane
        print(f"\n== A–K 清单读数（{engagement_id}）：报告不可读（{type(exc).__name__}）")
        return
    print(f"\n== A–K 清单读数（{engagement_id}，来源 view=live）")
    # Some engine-side counters live in the summary *row* rather than in metrics
    # (e.g. ``channel_level_confirmed_count``).  Read both places of the same
    # report instead of re-deriving the number, and say which one answered.
    summary_row = next(
        (
            row
            for section in (payload.get("sections") or ())
            if str(section.get("section_id") or "") == "summary"
            for row in (section.get("items") or ())
            if isinstance(row, dict)
        ),
        {},
    )
    values = {**summary_row, **metrics}
    for label, key in _CHECKLIST_METRIC_KEYS:
        if key in values:
            source = "" if key in metrics else "（summary 行）"
            print(f"   {label:<22} {values[key]}{source}")
        else:
            print(f"   {label:<22} （报告未发布该读数：{key}）")
    print(
        "   口径说明（三个总体，别互相减）：claim = 一条判定记录（通道×类×证据）；"
        "channel = 打开的一个通道；row = 报告里去重后的一行。"
        "G6(claim) ≠ F2(row)、F1 报告行 ≠ F1 引擎通道；唯一能对账的关系是 G5 "
        "`report_ledger_consistent`（每条确认行都能追到已接受的 claim）。"
    )
    # Three checklist rows are readable without a new statistic: the cache ratio is
    # arithmetic on two published counters, the top risk level is in the summary
    # section, and the draft count is the run's own events.
    cached = metrics.get("cached_prompt_tokens")
    prompt = metrics.get("prompt_tokens")
    if isinstance(cached, (int, float)) and isinstance(prompt, (int, float)) and prompt:
        print(f"   {'C1 缓存命中率（算）':<20} {round(float(cached) / float(prompt), 4)}")
    if summary_row:
        print(f"   {'F4 最高风险等级（summary）':<20} {summary_row.get('highest_risk_level')}")
    drafts = sum(1 for event in events if event.event_type == "report.draft_created")
    operator_drafts = 0
    for event in events:
        if event.event_type != "report.draft_created":
            continue
        report = _body(event).get("report") if isinstance(_body(event).get("report"), dict) else {}
        actor = event.actor or str(report.get("created_by") or "")
        if actor == "operator":
            operator_drafts += 1
    # F73 (r22): "10 draft events" is not "10 rewrites".  The checklist target is
    # about one document churning; r22's ten events were six documents (three
    # results + three audit), the busiest of which carried **two** revisions --
    # an in-place refresh re-emits ``report.draft_created`` for the *same*
    # revision, which the raw event count silently read as churn.  Print both
    # the event count and the per-document revision count.
    per_document: dict[str, set[str]] = {}
    for event in events:
        if event.event_type != "report.draft_created":
            continue
        payload = _body(event)
        lifecycle = payload.get("lifecycle") if isinstance(payload.get("lifecycle"), dict) else {}
        report = payload.get("report") if isinstance(payload.get("report"), dict) else {}
        document_id = str(report.get("document_id") or lifecycle.get("document_id") or "")
        revision = str(report.get("revision") or lifecycle.get("revision") or "")
        if not document_id:
            continue
        per_document.setdefault(document_id, set()).add(revision or f"event:{event.event_id}")
    automatic_per_document: dict[str, set[str]] = {}
    for event in events:
        if event.event_type != "report.draft_created":
            continue
        payload = _body(event)
        report = payload.get("report") if isinstance(payload.get("report"), dict) else {}
        actor = event.actor or str(report.get("created_by") or "")
        if actor == "operator":
            continue
        document_id = str(report.get("document_id") or "")
        revision = str(report.get("revision") or "")
        if document_id:
            automatic_per_document.setdefault(document_id, set()).add(
                revision or f"event:{event.event_id}"
            )
    busiest = max((len(items) for items in automatic_per_document.values()), default=0)
    busiest_doc = (
        max(automatic_per_document, key=lambda key: len(automatic_per_document[key]))
        if automatic_per_document
        else ""
    )
    print(
        f"   {'G3 报告草稿':<20} 事件 {drafts} 次（operator {operator_drafts}） / 文档 {len(per_document)} 份 / "
        f"非 operator 单文档最多 {busiest} 个 revision（目标 ≤2）"
        + (f" ← {busiest_doc[-14:]}" if busiest_doc else "")
    )


_TERMINAL_TASK_STATUSES = frozenset({"completed", "failed", "cancelled"})


def _print_resilience_protocol() -> None:
    """F82: the two resilience experiments, with their honest status.

    J4 (same-checkpoint fork isolation) is covered by a unit test that forks the
    same source twice and asserts the two branches share neither identity nor
    graph run id.  J3 (kill -9 then resume) needs an *in-flight* run, so it runs
    at the stage gate -- and until it runs, it is reported as not executed rather
    than assumed to work.
    """

    print(
        "\n== 韧性实验（F82）\n"
        "   J4 同 checkpoint 两分支隔离  已覆盖：单测 "
        "`test_control_plane_api_forks_product_conversation_with_isolated_graph_and_context_selection`"
        "（同源两次 fork，断言两个兄弟分支的 conversation_id 与 graph_run_id 互不相同、都不是源）\n"
        "   J3 kill -9 后续跑            未执行（需要一场在飞的 run；阶段门执行）\n"
        "      步骤：run 在飞 → `kill -9` 控制面 → 重启 → 核对（从哪个 checkpoint 续、有无重复执行、"
        "事件是否幂等）→ 读数 `resume_after_crash`（续跑点 / 重复执行数 / 丢失工作数）\n"
        "      为什么现在不做：它必须先有一场真实 run 在飞，而新建真实 run 需操作者授权"
    )


def _expected_findings_path() -> Path | None:
    """The evaluation-only expected set (F85).

    It lives under ``docs/v2`` (the gitignored local maintenance area) and is
    read **only** by this pack.  Product code and configs must never see it, and
    ``tests/guard/test_expected_findings_are_evaluation_only.py`` enforces that.
    """

    override = os.environ.get("NETSEC_EXPECTED_FINDINGS", "").strip()
    candidates: list[Path] = [Path(override)] if override else []
    candidates.append(Path("docs/v2/评估"))
    for candidate in candidates:
        if candidate.is_file():
            return candidate
        if candidate.is_dir():
            files = sorted(candidate.glob("expected-findings-*.y*ml"))
            if files:
                return files[0]
    return None


def _control_base() -> str:
    """Where this run's control plane answers.

    Hard-coded to localhost the pack reported "no events, the engagement does not exist"
    when it was run from the operator's machine and the control plane was somewhere else --
    "could not read it" and "read it and it was empty" are different facts, and the pack has
    to say which one it means.
    """

    return os.environ.get("NETSEC_CONTROL_BASE", "http://127.0.0.1:8000").rstrip("/")


def _control_reachable() -> tuple[bool, str]:
    """Whether the control plane answered, and why not when it did not."""

    try:
        with urllib.request.urlopen(f"{_control_base()}/health", timeout=10) as response:
            body = json.loads(response.read().decode("utf-8"))
        return True, str((body or {}).get("build", {}).get("commit") or "")
    except Exception as exc:  # noqa: BLE001 - a missing reading must be visible
        return False, f"{type(exc).__name__}: {exc}"


def _module_path(value: str) -> str:
    """The path of an endpoint or a pattern, normalised for comparison.

    Expected entries are written as ``/vulnerabilities/sqli/`` and the report writes the
    endpoint it accepted; comparing them as raw strings made one SQL injection both
    "missed" and "extra" at the same time.
    """

    text = str(value or "").strip()
    if "://" in text:
        try:
            from urllib.parse import urlsplit

            text = urlsplit(text).path or "/"
        except ValueError:
            return ""
    text = text.split("?", 1)[0].split("#", 1)[0].strip().lower()
    text = "/" + text.strip("/") if text.strip("/") else "/"
    return text


def _same_module(target: str, pattern: str) -> bool:
    """Whether a report row and an expected pattern name the same endpoint or its child."""

    left = _module_path(target)
    right = _module_path(pattern)
    if not left or not right:
        return False
    if left == right:
        return True
    return left.startswith(right.rstrip("/") + "/")


def _print_expected_findings(engagement_id: str) -> None:
    """found / partial / missed / extra against the evaluation-only expected set.

    F85 (2026-09-17): "no漏报、无误报" was unquantifiable because no one had
    written down what the *acceptance target* is supposed to contain.  This is
    evaluation data: it names the modules of the acceptance target and the class
    a finding there would carry, and it is never consulted by product code.
    """

    path = _expected_findings_path()
    if path is None:
        print("\n== 期望清单：未找到（评估数据缺失，跳过 E5）")
        return
    try:
        import yaml  # type: ignore

        document = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except Exception as exc:  # noqa: BLE001 - the comparison is best effort
        print(f"\n== 期望清单：无法解析 {path}（{type(exc).__name__}）")
        return
    expected = [
        (str(item.get("path_pattern") or ""), str(item.get("reference_class") or ""))
        for item in (document.get("expected_findings") or [])
        if str(item.get("path_pattern") or "")
    ]
    try:
        with urllib.request.urlopen(
            f"{_control_base()}/engagements/{engagement_id}/report?view=live", timeout=60
        ) as response:
            report = json.loads(response.read().decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        print(
            f"\n== 期望清单 {path.name}：报告不可读（{type(exc).__name__}: {exc}）"
            f" —— 控制面 {_control_base()} 连不上或没答，这不是“没有发现”"
        )
        return
    rows: list[dict] = []
    for section in report.get("sections") or ():
        section_id = str(section.get("section_id") or "")
        if section_id in {"vulnerability_findings", "attack_surface_observations"}:
            for item in section.get("items") or ():
                if isinstance(item, dict):
                    rows.append({**item, "_section": section_id})

    def _row_target(row: dict) -> str:
        for key in ("target", "url", "endpoint", "path"):
            value = str(row.get(key) or "").strip()
            if value:
                return value
        return ""

    print(f"\n== E5 期望清单对照（{path.name}，目标 {document.get('target') or '?'}）")
    seen_any: set[str] = set()
    missed = 0
    for pattern, reference_class in expected:
        matched = [row for row in rows if _same_module(_row_target(row), pattern)]
        if matched:
            seen_any.add(pattern)
        confirmed = [
            row
            for row in matched
            if str(row.get("_section")) == "vulnerability_findings"
            and str(row.get("provenance") or "") in {"host_verified", "ledger_accepted"}
        ]
        state = (
            "found"
            if confirmed
            else ("partial（看到但未确认）" if matched else "missed（完全没有记录）")
        )
        if state.startswith("missed"):
            missed += 1
        print(f"   {state:<22} {pattern}  期望类别≈{reference_class}")
    extra = [
        row
        for row in rows
        if str(row.get("_section")) == "vulnerability_findings"
        and str(row.get("provenance") or "") in {"host_verified", "ledger_accepted"}
        and not any(_same_module(_row_target(row), pattern) for pattern, _ in expected)
    ]
    print(f"   小结：期望 {len(expected)} 条；missed {missed}；extra（不在期望里的确认行）{len(extra)}")
    for row in extra[:5]:
        print(f"      extra: {str(row.get('title') or row.get('category'))[:60]} @ {_row_target(row)[:70]}")


def _runtime_task_statuses(engagement_id: str) -> dict[str, str]:
    """Read the current runtime projection as the authority for task status.

    Event history is append-only and can contain an older ``ready`` update after
    a worker report already failed.  A6 must answer "is work still open now",
    so merge the authoritative runtime snapshot over the event-derived view.
    """

    if not engagement_id:
        return {}
    try:
        with urllib.request.urlopen(
            f"{_control_base()}/engagements/{engagement_id}/agent-runtime",
            timeout=30,
        ) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except Exception:  # noqa: BLE001 - acceptance pack remains usable offline.
        return {}
    tasks = payload.get("tasks") if isinstance(payload, dict) else None
    if not isinstance(tasks, list):
        return {}
    return {
        str(task.get("task_id") or ""): str(task.get("status") or "")
        for task in tasks
        if isinstance(task, dict) and str(task.get("task_id") or "").strip()
    }


def _print_flow_readings(
    events: tuple[_Event, ...],
    *,
    engagement_id: str = "",
) -> None:
    """A / B / C rows that are computable from the run's own events (F64).

    Each of these had no reading anywhere, though the events carried the facts:
    which Host nodes ran (and how often), what the graph last did, which nodes the
    Host run actually executed, what was left open, how the pool ended, which tools
    were used (top-N), how many capability probes ran, and whether anything was
    waiting when the pool paused.
    """

    node_sequence: list[str] = []
    turns_per_node: Counter = Counter()
    tool_calls: Counter = Counter()
    probes = 0
    last_task_status: dict[str, str] = {}
    last_pool: dict = {}
    graph_runs: list[tuple[str, str]] = []
    executed_nodes: set[str] = set()
    terminal_node = ""
    host_completed_at = ""
    last_draft_at = ""
    graph_run_times: list[str] = []
    for event in events:
        body = _body(event)
        et = event.event_type
        if et == "agent_runtime.tool_loop_turn_recorded":
            node = str((body.get("metadata") or {}).get("host_stage_node") or "").strip()
            if node:
                if node not in node_sequence:
                    node_sequence.append(node)
                turns_per_node[node] += 1
        elif et == "agent_runtime.tool_call_completed":
            tool_id = str(body.get("tool_id") or "").strip()
            if tool_id:
                tool_calls[tool_id] += 1
                if "probe" in tool_id:
                    probes += 1
        elif et.startswith("agent_runtime.task_"):
            task = body.get("task") if isinstance(body.get("task"), dict) else {}
            update = body.get("update") if isinstance(body.get("update"), dict) else {}
            task_id = str(task.get("task_id") or body.get("task_id") or "")
            status = str(task.get("status") or update.get("status") or body.get("status") or "")
            if task_id and status:
                last_task_status[task_id] = status
        elif et == "agent_runtime.worker_pool_configured":
            last_pool = body
        elif et == "agent_framework.graph_run":
            graph_run_times.append(str(event.created_at or ""))
            state = body.get("final_state") if isinstance(body.get("final_state"), Mapping) else {}
            blockers = state.get("blockers") if isinstance(state.get("blockers"), (list, tuple)) else ()
            graph_runs.append(
                (
                    str(body.get("status") or ""),
                    str(body.get("current_node") or ""),
                    ", ".join(str(item) for item in blockers[:3]),
                    str(body.get("next_action") or ""),
                )
            )
        elif et == "host_run.completed":
            terminal_node = str(body.get("terminal_node") or "")
            executed_nodes |= {str(item) for item in (body.get("executed_node_ids") or ())}
            host_completed_at = str(event.created_at or "")
        elif et == "report.draft_created":
            last_draft_at = str(event.created_at or "")

    last_task_status.update(_runtime_task_statuses(engagement_id))

    open_tasks = sorted(
        task_id
        for task_id, status in last_task_status.items()
        if status not in _TERMINAL_TASK_STATUSES
    )
    last_graph = graph_runs[-1] if graph_runs else ("", "", "", "")
    print("\n== 流程读数（A/B/C，来源：run 事件）")
    print(
        f"   {'A1 Host 节点序列':<24} {node_sequence[:8] or '（无 Host 节点回合）'}"
        + (f" …共 {len(node_sequence)} 个" if len(node_sequence) > 8 else "")
    )
    # The status word alone reads as "something is blocking the run": measured on the first
    # full acceptance run, the last generation said ``blocked`` because it had spent its
    # per-generation node budget (``max_nodes_reached``, whose own next action says
    # "increase max_nodes"), while the driver considered the engagement finished.  The
    # blocker and the next action travel with the status so the word cannot be read alone.
    print(
        f"   {'A2 图最后一次':<24} status={last_graph[0]!r} current_node={last_graph[1]!r} "
        f"blockers={last_graph[2]!r}（共 {len(graph_runs)} 次图事件）"
    )
    if last_graph[3]:
        print(f"   {'A2 下一步':<24} {last_graph[3][:160]}")
    print(f"   {'A3 已执行节点（host_run）':<24} {sorted(executed_nodes) or '（无 host_run.completed）'} terminal={terminal_node!r}")
    if turns_per_node:
        top_node, top_turns = turns_per_node.most_common(1)[0]
        print(f"   {'A4 每节点回合数':<23} 最多 {top_turns} 个回合（{top_node}）；各节点 {dict(turns_per_node)}")
    else:
        print(f"   {'A4 每节点回合数':<23} （本 run 没有带 host_stage_node 的回合）")
    # Re-entry is a *different* number from turns: one visit can hold many turns
    # (that is the ReAct loop working), while the O1 defect is a node being
    # *entered* again and again.  Counting turns and calling it re-entry -- which
    # this reading did in its first version -- is how a healthy loop reads as a bug.
    visits: Counter = Counter()
    previous_phase = ""
    for event in events:
        if event.event_type != "agent_runtime.task_updated":
            continue
        body = _body(event)
        update = body.get("update") if isinstance(body.get("update"), Mapping) else {}
        phase = str(update.get("phase") or "").strip()
        task_id = str(body.get("task_id") or "")
        # Only the persistent Host run-agent walks the Host node ladder.  The ASM
        # run-agent reports its own phases, and mixing the two would inflate the
        # count (this line's first version did not filter, and blamed
        # asm_depth_assessment for a "re-entry" that belonged to the other agent).
        if "run_agent" not in task_id or "host_stage" not in task_id:
            continue
        if not phase or phase == previous_phase:
            continue
        previous_phase = phase
        visits[phase] += 1
    if visits:
        repeated = {node: count for node, count in visits.items() if count > 1}
        print(
            f"   {'A4 节点访问次数':<23} {dict(visits)}（仅 Host run-agent 的 phase 序列）"
            + (f" ← 重入 {repeated}" if repeated else "（每个节点只进过一次）")
        )
    else:
        print(f"   {'A4 节点访问次数':<23} （Host run-agent 没有带 phase 的 task_updated，读不到访问次数）")
    if host_completed_at or last_draft_at:
        # "The report came after the terminal state" was read as a defect, but the state it
        # compared against was one *Host run*'s completion -- measured 2026-09-19 the Host
        # run finished at 12:47:43 and the graph kept closing obligations and writing drafts
        # until 12:59, so every draft was "late" while the run was in fact still working.
        # Both ends of the comparison are named, and the last graph generation is shown.
        last_graph_at = str(graph_run_times[-1] if graph_run_times else "")
        ordering = (
            "草稿在最后一次图推进之后（run 已停）"
            if (last_draft_at or "") >= (last_graph_at or host_completed_at or "")
            else "草稿仍在 run 结束前（run 还在推进）"
        )
        print(
            f"   {'A5 收尾顺序':<24} host_run.completed={host_completed_at[:19] or '—'} "
            f"最后一次图推进={last_graph_at[:19] or '—'} 最后草稿={last_draft_at[:19] or '—'} → {ordering}"
        )
    else:
        print(f"   {'A5 收尾顺序':<24} （缺 host_run.completed / 草稿事件）")
    print(f"   {'A6 残留任务':<24} {len(open_tasks)} 个非终态 {open_tasks[:5]}")
    if last_pool:
        policy = last_pool.get("policy") if isinstance(last_pool.get("policy"), dict) else {}
        print(
            f"   {'A7 池终局':<24} enabled={policy.get('enabled')} paused={policy.get('paused')} "
            f"reason={str(last_pool.get('reason') or '')[:60]!r}"
        )
        if policy.get("paused"):
            print(f"   {'C6 暂停时等待任务':<24} {len(open_tasks)} 个（池暂停时这些任务在等驱动）")
    else:
        print(f"   {'A7 池终局':<24} （无 worker_pool_configured 事件）")
    # The line used to print five names without saying it had cut the list, and the
    # acceptance record then read "the run used only five tools" off a display limit
    # (measured 2026-09-19: eleven tools in the events, five on the line).
    if tool_calls:
        top_tools = ", ".join(f"{name}×{count}" for name, count in tool_calls.most_common())
        print(
            f"   {'B1 工具分布':<24} {len(tool_calls)} 种共 {sum(tool_calls.values())} 次：{top_tools}"
        )
    else:
        print(f"   {'B1 工具分布':<24} （无工具调用）")
    print(f"   {'B9 探针调用':<24} {probes}")
    # C1 with its diagnosis: a *new* retry branch is a new prompt prefix, so it
    # pays a cold start.  r21: normal tasks 90.9%, retry.* branches 60.7% -- the
    # whole gap to the 93% target lived there (and F65 stops the forking).
    cache_by_family: dict[str, list[int]] = {}
    for event in events:
        if event.event_type != "agent_runtime.model_call_completed":
            continue
        body = _body(event)
        usage = body.get("usage") if isinstance(body.get("usage"), dict) else {}
        prompt = int(usage.get("prompt_tokens") or 0)
        cached = int(
            usage.get("prompt_cache_hit_tokens") or usage.get("cached_prompt_tokens") or 0
        )
        task_id = str(body.get("task_id") or "")
        family = "retry.* 分代任务" if task_id.startswith("retry.") else "正常任务"
        bucket = cache_by_family.setdefault(family, [0, 0, 0])
        bucket[0] += 1
        bucket[1] += prompt
        bucket[2] += cached
    for family, (calls, prompt, cached) in sorted(cache_by_family.items()):
        ratio = cached / prompt if prompt else 0.0
        print(f"   {'C1 缓存 ' + family:<22} {ratio:.3f}（calls={calls}）")
    # C2/C3: the prefix contract and the volatile block size, read from the same
    # place ``cache_probe.py`` reads (metadata.prompt_prefix), so the checklist rows
    # and that tool cannot disagree.
    divergences: dict[str, int] = {}
    ratios: list[float] = []
    volatile_sizes: list[int] = []
    for event in events:
        if event.event_type != "agent_runtime.model_call_completed":
            continue
        prefix = (_body(event).get("metadata") or {}).get("prompt_prefix")
        if not isinstance(prefix, Mapping):
            continue
        if isinstance(prefix.get("prefix_ratio"), (int, float)):
            ratios.append(float(prefix["prefix_ratio"]))
        divergence = str(prefix.get("divergence") or "unknown")
        divergences[divergence] = divergences.get(divergence, 0) + 1
        head = prefix.get("head") if isinstance(prefix.get("head"), Mapping) else {}
        segments = head.get("segments") if isinstance(head.get("segments"), Mapping) else {}
        tail = segments.get("volatile_tail") if isinstance(segments.get("volatile_tail"), Mapping) else {}
        if isinstance(tail.get("chars"), (int, float)):
            volatile_sizes.append(int(tail["chars"]))
    if ratios:
        broke = sum(1 for value in ratios if value < 1.0)
        print(
            f"   {'C2 前缀稳定性':<22} min_ratio={min(ratios):.2f} 断裂调用={broke}/{len(ratios)} "
            f"divergence={divergences}"
        )
    if volatile_sizes:
        print(
            f"   {'C3 易变块体积(字符)':<22} max={max(volatile_sizes)} p50={sorted(volatile_sizes)[len(volatile_sizes)//2]}"
            "（**总块** = 契约块 + 非契约块；检查单的 20k 预算只约束**非契约**部分 —— "
            "裁剪器按设计豁免契约键：截断 output_contract 等于用便宜的 cache miss 换昂贵的失败 claim）"
        )
    # C3 with its cause: the block's size alone sent the reader looking for one fat key,
    # when it is usually the sum of many -- and the trim reading says which keys the
    # budget actually summarised.
    trims: list[dict[str, Any]] = []
    for event in events:
        if event.event_type != "agent_runtime.model_call_completed":
            continue
        trim = (_body(event).get("metadata") or {}).get("prompt_trim")
        if isinstance(trim, Mapping) and trim:
            trims.append(dict(trim))
    if trims:
        omitted: dict[str, int] = {}
        for trim in trims:
            for key, chars in (trim.get("omitted_chars") or {}).items():
                omitted[str(key)] = omitted.get(str(key), 0) + abs(int(chars or 0))
        sizes = [int(trim.get("dynamic_chars") or 0) for trim in trims]
        print(
            "   C3 裁剪读数      "
            f"calls={len(trims)} 动态块 max={max(sizes)} 预算={trims[-1].get('budget_chars')} "
            f"被摘要的键合计 {omitted or '（没有任何键被摘要，块本来就在预算内）'}"
        )
    elif volatile_sizes:
        print("   C3 裁剪读数      （本场 run 没有记录裁剪读数：这些调用早于该读数落地）")
    print(
        "   由其它工具读：C2 前缀稳定性→`cache_probe.py`；C5 闸门生效值→daemon 日志 `[budget]`；"
        "G1/G2 正文一致与标题层级→报告自检（F9）+ 前端守卫；H 前端→`ui_probe.py`"
    )


def _print_ui_readings(selector: str = "[data-testid=obligation-board]") -> None:
    """The H row: does the disposal view actually render the ledger in a real browser?

    Runs the existing probe (no second browser harness) against the host workspace with a
    selector assertion and a layout measurement, and prints both lines verbatim so the
    reading can be quoted in the acceptance record.
    """

    import os
    import subprocess

    env = {
        **os.environ,
        "UI_VIEWPORT": "1600x1400",
        "UI_MEASURE": "1",
        "UI_ASSERT_SELECTOR": selector,
    }
    probe = Path(__file__).with_name("ui_probe.py")
    print("\n== H 前端读数（真浏览器，ui_probe.py）")
    if not probe.is_file():
        print("   ui_probe.py 不在，跳过（这不是通过，是没读）")
        return
    try:
        completed = subprocess.run(  # noqa: S603 - fixed argv, local probe
            [sys.executable, str(probe), "/app/host", "/tmp/acceptance_ui.png"],
            capture_output=True,
            text=True,
            timeout=180,
            env=env,
            check=False,
        )
    except Exception as exc:  # noqa: BLE001 - a missing reading must be visible
        print(f"   ui_probe 运行失败：{type(exc).__name__}: {exc}")
        return
    for line in (completed.stdout or "").splitlines():
        if line.startswith(("assert ", "MEASURE ", "final_url", "--- panel text")):
            print(f"   {line}"[:400])
        if line.startswith("assert ") and ": 0 match" in line:
            print("   ⚠ 面板渲染失败：这是缺陷读数，不是环境噪声")
    if completed.returncode != 0 and not (completed.stdout or "").startswith("assert "):
        print(f"   ui_probe 非零退出：{completed.returncode} {(completed.stderr or '')[:200]}")


def main() -> None:
    args = sys.argv[1:]
    case_id = ""
    if "--case" in args:
        index = args.index("--case")
        case_id = args[index + 1] if index + 1 < len(args) else ""
        args = args[:index] + args[index + 2 :]
    engagement_ids = [item for item in args if not item.startswith("-")]
    if not engagement_ids:
        print(__doc__)
        raise SystemExit(2)
    reachable, detail = _control_reachable()
    print(
        f"== 控制面 {_control_base()}："
        + ("可达" if reachable else f"不可达（{detail}）—— 下面凡是需要控制面/报告的读数都会缺，"
                                   "缺读数不等于没有问题")
    )
    conn = _connect()
    for engagement_id in engagement_ids:
        events = tuple(_Event(row) for row in _events(conn, engagement_id))
        if not events:
            print(
                f"\n== {engagement_id}: 事件表里没有这条 engagement 的事件"
                "（不是“没有发现”：要么它不存在，要么它没跑过）"
            )
            continue
        _print_run(engagement_id, _run_readings(events))
    _print_stability(conn, engagement_ids)
    _print_retention()
    _print_checklist(
        engagement_ids[-1],
        tuple(_Event(row) for row in _events(conn, engagement_ids[-1])),
    )
    _print_flow_readings(
        tuple(_Event(row) for row in _events(conn, engagement_ids[-1])),
        engagement_id=engagement_ids[-1],
    )
    # F85: found / partial / missed / extra against the evaluation-only expected
    # set (docs/v2/评估/).  Absent set prints one line and leaves the rest alone.
    _print_expected_findings(engagement_ids[-1])
    _print_resilience_protocol()
    # C30: the H row of the acceptance checklist is a browser reading, so it runs here
    # rather than being quoted from someone's screenshot.
    _print_ui_readings()
    if case_id:
        _print_case(conn, engagement_ids[-1], case_id)


if __name__ == "__main__":
    main()
