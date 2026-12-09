"""Collect the readings a complete run is judged by (review 19), for one engagement.

Read-only: every number comes from the control plane this run already recorded.

    .venv/bin/python docs/v2/tools/run_acceptance.py <engagement_id>
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.request
from collections import Counter

BASE = os.environ.get("NETSEC_BASE_URL", "http://127.0.0.1:8000")
FIELD_NAME = re.compile(r"\b[a-z][a-z0-9]*_[a-z0-9_]+\b")


def get(path: str) -> dict:
    try:
        with urllib.request.urlopen(BASE + path, timeout=90) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        return {"__error__": f"{error.code} {error.reason}"}
    except Exception as error:  # noqa: BLE001 - the reading reports what it saw
        return {"__error__": str(error)}


def section(title: str) -> None:
    print(f"\n== {title}")


def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    engagement = sys.argv[1]

    section("cost and budget")
    analytics = get(f"/engagements/{engagement}/analytics?stage=all")
    if "__error__" in analytics:
        print(f"  analytics unavailable: {analytics['__error__']}")
    else:
        totals = analytics.get("totals") or analytics.get("summary") or {}
        for key in ("task_count", "tool_call_count", "total_tokens", "latency_ms"):
            if key in totals:
                print(f"  {key}: {totals[key]}")
        usage = analytics.get("llm_usage") or {}
        for key in (
            "completed_calls",
            "failed_calls",
            "completion_tokens",
            "cached_prompt_tokens",
            "cache_hit_rate",
            "estimated_cost_usd",
        ):
            if key in usage:
                print(f"  {key}: {usage[key]}")

    section("obligations (coverage denominator and terminal states)")
    obligations = get(f"/engagements/{engagement}/obligations")
    if "__error__" in obligations:
        print(f"  obligations unavailable: {obligations['__error__']}")
    else:
        items = obligations.get("obligations") or []
        counts = Counter(str(item.get("terminal_state") or item.get("status") or "open") for item in items)
        print(f"  total: {len(items)}")
        for state, count in counts.most_common():
            print(f"    {state}: {count}")
        open_items = [
            item
            for item in items
            if str(item.get("terminal_state") or item.get("status") or "open") == "open"
        ]
        for item in open_items[:8]:
            print(f"    open: {item.get('obligation_id') or item.get('id')} / {str(item.get('summary'))[:60]}")

    section("tasks (terminal states, next steps)")
    tasks: list = []
    snapshot = get(f"/engagements/{engagement}/agent-runtime")
    if "__error__" in snapshot:
        print(f"  runtime unavailable: {snapshot['__error__']}")
    else:
        tasks = snapshot.get("tasks") or []
        statuses = Counter(str(task.get("status")) for task in tasks)
        print(f"  tasks: {len(tasks)}")
        for status, count in statuses.most_common():
            print(f"    {status}: {count}")
        # A code is not a sentence: `engagement_settled_task_closed` has four "words" by a naive
        # count.  Only values with a space in them are the prose this line is about.
        prose_tasks = [
            task
            for task in tasks
            if len(re.findall(r"[A-Za-z]{3,}", str(task.get("next_action") or ""))) >= 4
            and " " in str(task.get("next_action") or "")
        ]
        model_prose = []
        unattributed_prose = []
        for task in prose_tasks:
            metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
            if bool(metadata.get("agent_final_response_normalized") or metadata.get("final_content_json")):
                model_prose.append(task)
            else:
                unattributed_prose.append(task)
        codes = [
            str(task.get("next_action"))
            for task in tasks
            if re.fullmatch(r"[a-z][a-z0-9_]*(:[^\s]+)?", str(task.get("next_action") or ""))
        ]
        print(
            "  prose next_action values: "
            f"model-authored={len(model_prose)} "
            f"unattributed={len(unattributed_prose)} codes={len(codes)}"
        )
        for task in (*model_prose[:3], *unattributed_prose[:3]):
            value = str(task.get("next_action") or "")
            print(f"    {value[:80]}")

    section("assets and coverage")
    assets = get(f"/engagements/{engagement}/assets")
    if "__error__" in assets:
        print(f"  assets unavailable: {assets['__error__']}")
    else:
        items = assets.get("assets") or []
        statuses = Counter(str(item.get("status")) for item in items)
        print(f"  assets: {len(items)}")
        for status, count in statuses.most_common():
            print(f"    {status}: {count}")

    section("report (language, internal field names, counts)")
    # What has actually been persisted: a run whose writer never produced a body has no
    # revision at all, and the live view returns an empty narrative for it (measured on r25).
    #
    # The lifecycle is keyed by *language* (its document id is), so a read that does not name
    # the run's language reports zero revisions for a run that has draft bodies.  Measured on
    # the fourth acceptance run: a bare read said `revisions=0` while zh-CN held two drafts of
    # ~14.5k characters each.  Ask for both and report both, so a wrong-language read can
    # never masquerade as "no report".
    persisted_body_chars = 0
    for lifecycle_language in ("zh-CN", "en-US"):
        revisions = get(f"/engagements/{engagement}/reports?language={lifecycle_language}")
        if "__error__" in revisions:
            print(f"  report index unavailable ({lifecycle_language}): {revisions['__error__']}")
            continue
        latest = revisions.get("latest") or {}
        final = revisions.get("latest_final") or {}
        listed = revisions.get("revisions") or []
        latest_id = str(latest.get("report_id") or "")
        latest_body = 0
        if latest_id:
            detail = get(f"/reports/{latest_id}")
            latest_body = len(str((detail or {}).get("markdown") or ""))
            persisted_body_chars = max(persisted_body_chars, latest_body)
        print(
            f"  persisted[{lifecycle_language}]: latest={latest.get('document_id') or 'none'} "
            f"rev={latest.get('revision') or '-'} ({latest_body} chars of body), "
            f"final={final.get('document_id') or 'none'}, revisions={len(listed)}"
        )
        if not latest and not listed:
            print("    note: this language has no persisted revision")

    report = get(f"/engagements/{engagement}/report?report_kind=results")
    if "__error__" in report:
        print(f"  report unavailable: {report['__error__']}")
    else:
        markdown = str(report.get("markdown") or report.get("report_markdown") or "")
        metrics = report.get("metrics") or {}
        print(f"  markdown length: {len(markdown)}")
        print(f"  metrics keys: {', '.join(sorted(metrics)[:12])}")
        internal = sorted(set(FIELD_NAME.findall(markdown)))
        print(f"  internal field names in the body: {len(internal)}")
        for name in internal[:10]:
            print(f"    {name}")
        for key in ("confirmed_finding_count", "candidate_finding_count", "unrated_row_count"):
            if key in metrics:
                print(f"  {key}: {metrics[key]}")

    section("coverage and cross-checks (review 19 section 2)")
    groups = {
        "endpoint coverage": (
            "endpoint_discovered_count",
            "endpoint_probed_count",
            "endpoint_surface_reviewed_count",
            "endpoint_resolved_count",
            "endpoint_unprobed_count",
            "endpoint_unresolved_count",
            "channel_level_candidate_count",
        ),
        "class coverage (C.91)": (
            "class_coverage_class_count",
            "class_coverage_unit_count",
            "class_coverage_with_accepted_claim",
            "class_coverage_without_any_claim",
        ),
        "applicability coverage": (
            "input_point_count",
            "applicability_unreviewed_unit_count",
            "input_untested_count",
            "input_context_only_count",
        ),
        "report vs ledger (C.99 D1)": (
            "report_ledger_confirmed_row_count",
            "confirmed_finding_count",
            "candidate_finding_count",
            "unrated_row_count",
        ),
        "subagents and intel": (
            "subagent_obligation_bound_count",
            "subagent_obligation_terminal_count",
            "subagent_obligation_unbound_count",
            "intel_lookup_with_candidates_count",
        ),
    }
    if "__error__" in report:
        print(f"  metrics unavailable: {report['__error__']}")
    else:
        metrics = report.get("metrics") or {}
        for title, keys in groups.items():
            print(f"  {title}: " + ", ".join(f"{key}={metrics.get(key, 'n/a')}" for key in keys))
        unresolved = metrics.get("endpoint_unresolved_count")
        if unresolved:
            print(
                f"  !! {unresolved} endpoint(s) were neither requested nor closed by "
                "an evidence-backed surface review"
            )
        without_claim = metrics.get("class_coverage_without_any_claim")
        if without_claim:
            print(
                f"  note: {without_claim} structural class suggestion(s) carry no claim; "
                "this is advisory, not a class×input completion gate"
            )

    section("maturity gates (P8 acceptance)")
    if "__error__" in report:
        print("  unavailable: report metrics could not be read")
    else:
        metrics = report.get("metrics") or {}
        usage = analytics.get("llm_usage") or {} if isinstance(analytics, dict) else {}
        confirmed = int(metrics.get("confirmed_finding_count") or 0)
        uncached = int(metrics.get("uncached_llm_tokens") or 0)
        tool_calls = int(metrics.get("tool_call_count") or 0)
        limitations = {}
        try:
            limitations = json.loads(metrics.get("platform_limitation_counts") or "{}")
        except json.JSONDecodeError:
            limitations = {}
        contract_retry_count = int(limitations.get("contract_retry") or 0)
        host_runs_payload = get(f"/engagements/{engagement}/host-runs")
        host_runs = (
            host_runs_payload.get("host_runs") or []
            if isinstance(host_runs_payload, dict) and "__error__" not in host_runs_payload
            else []
        )
        if host_runs:
            run_id = str(host_runs[-1].get("run_id") or "")
            if run_id:
                target_state = get(
                    f"/engagements/{engagement}/host-runs/{run_id}/target-loop/state"
                )
                state_doc = (
                    target_state.get("state")
                    if isinstance(target_state, dict)
                    and "__error__" not in target_state
                    and isinstance(target_state.get("state"), dict)
                    else {}
                )
                contract_retry_count = max(
                    contract_retry_count,
                    sum(
                        1
                        for row in state_doc.get("context_metrics") or ()
                        if isinstance(row, dict)
                        and str(row.get("kind") or "") == "model_contract_repair"
                    ),
                )
        repeated = int(metrics.get("tool_failure_repeated_count") or 0)
        failures = int(metrics.get("tool_failure_count") or 0)
        markdown = str(report.get("markdown") or "")
        dvwa_profile = "dvwa" in engagement.lower()
        required_confirmed = 15 if dvwa_profile else 1
        required_classes = 8 if dvwa_profile else 1
        gates = [
            (
                "confirmed findings",
                confirmed >= required_confirmed,
                f"confirmed={confirmed}; threshold>={required_confirmed}"
                + (" (DVWA full baseline)" if dvwa_profile else ""),
            ),
            (
                "report/ledger consistency",
                bool(metrics.get("report_ledger_consistent"))
                and int(metrics.get("report_ledger_confirmed_row_count") or 0) == confirmed,
                f"consistent={metrics.get('report_ledger_consistent')}, rows={metrics.get('report_ledger_confirmed_row_count')}, confirmed={confirmed}",
            ),
            (
                "model-authored report body",
                persisted_body_chars > 1000
                and int(metrics.get("report_fields_from_platform_count") or 0) == 0,
                f"persisted_body_chars={persisted_body_chars}, "
                f"platform_report_fields={metrics.get('report_fields_from_platform_count')}, "
                f"live_markdown_chars={len(markdown)}",
            ),
            (
                "endpoint coverage",
                int(
                    metrics.get(
                        "endpoint_unresolved_count",
                        metrics.get("endpoint_unprobed_count") or 0,
                    )
                    or 0
                )
                == 0,
                f"unresolved={metrics.get('endpoint_unresolved_count', metrics.get('endpoint_unprobed_count'))}, "
                f"probed={metrics.get('endpoint_probed_count')}, "
                f"surface_reviewed={metrics.get('endpoint_surface_reviewed_count')}",
            ),
            (
                "proof breadth",
                int(metrics.get("class_coverage_with_accepted_claim") or 0)
                >= required_classes,
                f"accepted_classes={metrics.get('class_coverage_with_accepted_claim')}; "
                f"threshold>={required_classes}",
            ),
            (
                "input review coverage",
                metrics.get("applicability_unreviewed_unit_count") is not None
                and int(metrics.get("applicability_unreviewed_unit_count") or 0) == 0,
                f"unreviewed={metrics.get('applicability_unreviewed_unit_count')}; "
                f"raw_payload_untested={metrics.get('input_untested_count')}",
            ),
            (
                "subagent result consumption",
                int(metrics.get("unconsumed_subagent_result_count") or 0) == 0,
                f"unconsumed={metrics.get('unconsumed_subagent_result_count')}",
            ),
            (
                "subagent obligation binding",
                int(metrics.get("subagent_obligation_unbound_count") or 0) == 0,
                f"unbound={metrics.get('subagent_obligation_unbound_count')}",
            ),
            (
                "cache efficiency",
                float(usage.get("cache_hit_rate") or 0.0) >= 0.90,
                f"cache_hit_rate={usage.get('cache_hit_rate')}; threshold>=0.90",
            ),
            (
                "uncached tokens per confirmed finding",
                confirmed > 0 and uncached / confirmed <= 250_000,
                f"uncached={uncached}, confirmed={confirmed}, ratio={uncached / confirmed if confirmed else 'n/a'}; threshold<=250000",
            ),
            (
                "tool calls per confirmed finding",
                confirmed > 0 and tool_calls / confirmed <= 50,
                f"tool_calls={tool_calls}, confirmed={confirmed}, ratio={tool_calls / confirmed if confirmed else 'n/a'}; threshold<=50",
            ),
            (
                "contract retry churn",
                contract_retry_count <= 10,
                f"contract_retry={contract_retry_count}; threshold<=10",
            ),
            (
                "applicability model coverage",
                float(metrics.get("model_authored_unit_ratio") or 0.0) >= 0.90,
                f"model_authored_unit_ratio={metrics.get('model_authored_unit_ratio')} "
                f"(input applicability decisions; threshold>=0.90)",
            ),
            (
                "repeated tool failures",
                failures == 0 or repeated / failures <= 0.25,
                f"repeated={repeated}, failures={failures}, ratio={repeated / failures if failures else 0}; threshold<=0.25",
            ),
            (
                "host run process terminal",
                int(metrics.get("running_host_run_count") or 0) == 0
                and int(metrics.get("terminal_host_run_count") or 0) >= 1,
                f"running={metrics.get('running_host_run_count')}, "
                f"terminal={metrics.get('terminal_host_run_count')}, "
                f"budget_exhausted={metrics.get('budget_exhausted_host_run_count')}",
            ),
            (
                "host run successful finish",
                int(metrics.get("running_host_run_count") or 0) == 0
                and int(metrics.get("completed_host_run_count") or 0) >= 1
                and int(metrics.get("budget_exhausted_host_run_count") or 0) == 0,
                f"completed={metrics.get('completed_host_run_count')}, "
                f"budget_exhausted={metrics.get('budget_exhausted_host_run_count')}, "
                f"failed={metrics.get('failed_host_run_count')}",
            ),
        ]
        passed = sum(1 for _, ok, _ in gates if ok)
        for name, ok, detail in gates:
            print(f"  [{'PASS' if ok else 'FAIL'}] {name}: {detail}")
        print(f"  maturity gates passed: {passed}/{len(gates)}")

    section("what the run actually did (tools by class, and what the host run covered)")
    # The coverage number says what is undecided; these two say why.  A run that opened
    # class-level obligations and never called a validation tool is a different defect from a
    # run whose validation nodes never executed, and the acceptance reading has to tell them
    # apart.
    #
    # Both readings come from the platform's own counters, not from the event feed.  The feed
    # is capped (the control plane returns at most 1000 rows whatever ``max_events`` asks for),
    # and reading it produced a false verdict on the fifth acceptance run: 43 calls with
    # "no validation tool was called at all", while the counter said 151 calls and two
    # ``sqlmap`` probes.  A reading that can invent that sentence is worse than no reading.
    #
    # Content discovery (ffuf/gobuster/feroxbuster) is reconnaissance, not validation: it
    # finds endpoints, it does not prove a class.  Counting it as validation would let a run
    # with zero proof read as if it had tested something.
    validation_prefixes = ("sqlmap", "nuclei", "hydra", "zap", "browser_", "payload_", "arjun", "wfuzz", "secret_scan", "poc_", "impacket", "netexec", "canary_")
    recon_prefixes = ("curl_http_probe", "httpx", "whatweb", "katana", "naabu", "nmap", "tlsx", "dnsx", "subfinder", "asnmap", "wafw00f", "cdncheck", "ffuf", "gobuster", "feroxbuster", "resource_read", "tool_search", "tool_detail", "skill_", "cve_lookup", "knowledge_search")
    tool_costs = analytics.get("tool_costs") if isinstance(analytics, dict) else None
    if not isinstance(tool_costs, list):
        print("  tool counters unavailable: /analytics did not return tool_costs")
    else:
        calls = Counter(
            {
                str(row.get("tool_id") or ""): int(row.get("call_count") or 0)
                for row in tool_costs
                if isinstance(row, dict) and str(row.get("tool_id") or "")
            }
        )
        validation = {tool_id: count for tool_id, count in calls.items() if tool_id.startswith(validation_prefixes)}
        recon = {tool_id: count for tool_id, count in calls.items() if tool_id.startswith(recon_prefixes)}
        other = {tool_id: count for tool_id, count in calls.items() if tool_id not in validation and tool_id not in recon}
        print(f"  tool calls: total={sum(calls.values())} validation={sum(validation.values())} recon={sum(recon.values())} other={sum(other.values())}")
        if validation:
            print(f"    validation: {validation}")
        else:
            print("  !! no validation tool was called at all -- the classes cannot have been tested")
        if other:
            print(f"    other: {other}")
    _print_host_run_coverage(get, engagement, tasks)


def _print_host_run_coverage(get, engagement: str, tasks: list) -> None:
    """Which Host-stage lanes actually ran, from the durable node board.

    The Host subgraph materializes one durable task per node, so that board is the
    honest record of coverage.  Reading the newest ``host_stage_run_completed``
    event instead reported a status from an earlier pass -- ``waiting_worker``
    printed beside a finished run -- and a count that matched neither the board
    nor the run's own state.
    """

    run_ids = sorted(
        {
            str(task.get("host_run_id"))
            for task in tasks or ()
            if isinstance(task, dict) and task.get("host_run_id")
        }
    )
    if not run_ids:
        print("  host run: none materialized in this engagement")
        return
    for run_id in run_ids:
        target_loop = get(
            f"/engagements/{engagement}/host-runs/{run_id}/target-loop/state"
        )
        if "__error__" not in target_loop:
            inner = target_loop.get("state") or {}
            if inner:
                obligation_rows = inner.get("obligations")
                obligation_rows = (
                    obligation_rows.values()
                    if isinstance(obligation_rows, dict)
                    else obligation_rows or ()
                )
                open_obligations = sum(
                    1
                    for row in obligation_rows
                    if isinstance(row, dict)
                    and str(row.get("status") or "pending").strip().lower()
                    not in {"accepted", "refuted", "inconclusive", "not_attempted"}
                )
                print(
                    f"  host run {run_id}: target-loop "
                    f"status={inner.get('terminal_status') or inner.get('phase_label') or 'running'} "
                    f"turn={inner.get('turn_index', 'n/a')} "
                    f"open_obligations={open_obligations} "
                    f"unreviewed={inner.get('coverage_gaps', {}).get('unreviewed_unit_count', 'n/a')} "
                    f"unvisited={inner.get('coverage_gaps', {}).get('unvisited_endpoint_count', 'n/a')}"
                )
                coverage = inner.get("coverage_gaps")
                if isinstance(coverage, dict):
                    print(
                        "    coverage: "
                        f"unresolved={coverage.get('unresolved_coverage_requirement_count', 'n/a')} "
                        f"context_only={coverage.get('context_only_input_count', 'n/a')}"
                    )
                focus = inner.get("surface_focus_streaks") or {}
                saturated = {
                    endpoint: count
                    for endpoint, count in focus.items()
                    if int(count or 0) >= 3
                }
                print(
                    "    exploration fairness: "
                    f"saturated_surfaces={len(saturated)} "
                    f"switch_completed={int(inner.get('budget', {}).get('exploration_switch_completed_count') or 0)} "
                    f"violations={int(inner.get('budget', {}).get('exploration_fairness_violation_count') or 0)}"
                )
                source_tools = set(inner.get("source_tools_used") or ())
                subagents = inner.get("subagents") or {}
                print(
                    "    capabilities: "
                    f"skills_loaded={len(inner.get('loaded_skills') or {})} "
                    f"knowledge_used={'knowledge' in source_tools} "
                    f"external_mcp_used={'external_mcp' in source_tools} "
                    f"subagents={len(subagents) if isinstance(subagents, dict) else 'n/a'} "
                    f"capability_shortlist={len(inner.get('tool_shortlist') or ())}"
                )
                continue
        state = get(f"/engagements/{engagement}/host-runs/{run_id}/agent-framework/state")
        if "__error__" in state:
            print(f"  host run {run_id}: state unavailable: {state['__error__']}")
            continue
        inner = state.get("state") or {}
        nodes = [node for node in (state.get("node_tasks") or []) if isinstance(node, dict)]
        statuses = Counter(str(node.get("status")) for node in nodes)
        ran = [str(node.get("node_id")) for node in nodes if str(node.get("status")) == "completed"]
        never = [str(node.get("node_id")) for node in nodes if str(node.get("status")) != "completed"]
        print(
            f"  host run {run_id}: status={inner.get('status')} "
            f"nodes={len(nodes)} ran={len(ran)} never_ran={len(never)}"
        )
        print(f"    node statuses: {dict(statuses)}")
        if never:
            print(f"    never ran: {never}")


main()
