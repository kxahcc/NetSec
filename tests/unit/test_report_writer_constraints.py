"""The model writes the narrative, so the platform verifies it.

Mature agent reporting does not trust the writer: a complete fact bundle goes
in, the output is checked against that bundle, and the deterministic rendering
is the safety net.  The checks here are deliberately **count-based, not
title-based** -- the writer is explicitly allowed to rewrite titles
professionally (a title-matching check was measured rejecting every attempt and
forcing the fallback for a report whose content was actually complete).

Two contracts are pinned:

* the completeness self-report (`<!-- coverage: confirmed=N candidate=M -->`)
  is required, so the writer cannot silently skip it;
* the findings section carries one entry per finding and the observation
  section one row per observation, so a merged or dropped row is caught
  without depending on wording.
"""

from __future__ import annotations

import sys
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "agent-framework"))

from netsec_control_plane.app import (  # noqa: E402
    _count_finding_entries,
    _count_listed_items,
    _coverage_gaps,
    _host_target_report_readiness,
    _report_section_body,
    _report_writer_full_markdown,
    _report_writer_required_headings,
    _valid_cvss31_vector,
)
from netsec_control_plane import app as app_module  # noqa: E402
from netsec_control_plane.app_models import AgentRuntimeDispatchRequest  # noqa: E402
from netsec_control_plane.reporting import _safety_boundary  # noqa: E402


_COMPLETE_REPORT_ZH = (
    "# 演示项目 测试报告\n\n"
    "## 执行摘要\n完成。\n\n"
    "## 范围与授权\n范围。\n\n"
    "## 测试方法与限制\n方法。\n\n"
    "## 判定反馈\n无证明通道。\n\n"
    "## 攻击面观测\n"
    "| 观测 | 类别 | 目标 | 参数 | 说明 | 下一步 |\n"
    "| --- | --- | --- | --- | --- | --- |\n"
    "| Technology fingerprint: Apache HTTP Server 2.4.25 | technology | http://app.test/ |  | 指纹 | 需要时取实证 |\n"
    "| Apache Detection | technology | http://app.test/ |  | 指纹 | 需要时取实证 |\n\n"
    "## 漏洞发现\n"
    "### 已确认漏洞\n"
    "#### 1. SQL 注入（/search id 参数）\n- 目标：http://app.test/search\n\n"
    "### 候选发现与观察\n"
    "#### 2. 存储型 XSS 候选（/guestbook）\n- 目标：http://app.test/guestbook\n\n"
    "## 修复建议汇总\n修复。\n\n"
)


def _dossier(confirmed: int = 1, candidates: int = 1, observations: int = 2) -> dict:
    return {
        "verified_findings": [
            {
                "title": f"finding-{index}",
                "target": "http://app.test/search",
                "category": "sqli",
                "verified": True,
            }
            for index in range(confirmed)
        ],
        "candidate_findings": [
            {"title": f"candidate-{index}", "target": "http://app.test/guestbook", "category": "xss"}
            for index in range(candidates)
        ],
        "observations": [
            {"observation": f"observation-{index}", "target": "http://app.test/", "category": "technology"}
            for index in range(observations)
        ],
        "evidence_ids": [],
    }


class _FakeProvider:
    """Returns the same markdown for every attempt, so the retry loop is visible."""

    def __init__(self, content: str) -> None:
        self.content = content
        self.calls = 0

    def chat(self, messages, temperature=0.1):  # noqa: ANN001 - mirrors the provider API
        self.calls += 1
        return SimpleNamespace(message={"content": self.content})


class _BatchedSchemaProvider:
    """Answer the report writer's section and row JSON contracts."""

    def __init__(self, *, exhaust_first_completion: bool = False) -> None:
        self.calls: list[list[dict]] = []
        self.exhaust_first_completion = exhaust_first_completion

    def chat(self, messages, temperature=0.1):  # noqa: ANN001 - provider API
        self.calls.append([dict(item) for item in messages])
        if self.exhaust_first_completion and len(self.calls) == 1:
            return SimpleNamespace(
                message={"content": "# 被截断的报告"},
                usage={"completion_tokens": 16384},
            )
        prompt = str(messages[-1].get("content") or "")
        facts: dict = {}
        if "事实：\n" in prompt:
            facts, _ = json.JSONDecoder().raw_decode(
                prompt.split("事实：\n", 1)[1].lstrip()
            )
        if "待写发现" in facts:
            entries: list[str] = []
            for index, row in enumerate(facts["待写发现"], start=1):
                declared_risk = str(row.get("已声明的风险等级") or "")
                confirmed = bool(row.get("状态") == "已由 Host 验证")
                risk = (
                    declared_risk
                    if declared_risk in {"严重", "高", "中", "低", "信息"}
                    else ("高" if confirmed else "未定级")
                )
                score = "7.5" if confirmed else "未评分"
                vector = (
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
                    if confirmed
                    else "-"
                )
                entries.append(
                    f"#### {index}. {row.get('标题') or '发现'}\n"
                    f"- **风险等级**：{risk}\n"
                    f"- **CVSS 3.1**：{score}（{vector}）\n"
                    f"- **类别**：{row.get('类别') or '待定'}\n"
                    f"- **CWE**：{row.get('CWE') or '-'}\n"
                    f"- **目标**：{row.get('目标') or 'http://app.test/'}\n"
                    f"- **参数**：{row.get('参数') or '-'}\n"
                    f"- **方法**：{row.get('方法') or 'GET'}\n"
                    "- **影响/描述**：基于已记录事实的影响说明。\n"
                    "- **PoC**：使用已记录请求复现。\n"
                    "- **复现步骤**：按事实中的请求步骤复现。\n"
                    "- **测试方式**：Host 验证\n"
                    f"- **证据引用**：{row.get('证据引用（可读）') or '-'}\n"
                    "- **修复建议**：按事实修复。"
                )
            raw_content = "\n\n".join(entries)
        elif "全部叙述章节" in prompt:
            raw_content = json.dumps(
                {
                    "bodies": {
                        label: "这是由模型撰写的章节正文。"
                        for label in facts
                    }
                },
                ensure_ascii=False,
            )
        else:
            raw_content = json.dumps(
                {"body": "这是由模型撰写的章节正文。"},
                ensure_ascii=False,
            )
        return SimpleNamespace(
            message={"content": raw_content},
            usage={"completion_tokens": 120},
        )


class _RepairingVectorProvider(_BatchedSchemaProvider):
    """Return one malformed confirmed CVSS vector, then repair it on feedback."""

    def __init__(self) -> None:
        super().__init__()
        self.invalidated = False

    def chat(self, messages, temperature=0.1):  # noqa: ANN001 - provider API
        prompt = str(messages[-1].get("content") or "")
        result = super().chat(messages, temperature=temperature)
        content = str(result.message.get("content") or "")
        if (
            not self.invalidated
            and "待写发现" in prompt
            and "已确认漏洞" in prompt
            and "CVSS:3.1/" in content
        ):
            result.message["content"] = content.replace("/S:U", "", 1)
            self.invalidated = True
        return result


def test_section_body_stops_at_the_next_heading() -> None:
    markdown = "## 漏洞发现\nbody\n\n## 修复建议汇总\nother\n"
    assert _report_section_body(markdown, "## 漏洞发现").strip() == "body"


def test_cvss_vector_accepts_markdown_wrapping_but_rejects_old_version() -> None:
    assert _valid_cvss31_vector(
        "`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`"
    )
    assert not _valid_cvss31_vector(
        "`CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`"
    )


def test_host_report_readiness_uses_only_the_host_target_workboard() -> None:
    events = [
        {
            "event_type": "host.session.finished",
            "payload": {
                "obligations": {
                    "obligation:sqli": {
                        "id": "obligation:sqli",
                        "status": "accepted",
                    }
                }
            },
        }
    ]

    assert _host_target_report_readiness(events) == (True, ())

    events[0]["payload"]["obligations"]["obligation:open"] = {
        "id": "obligation:open",
        "status": "pending",
    }
    assert _host_target_report_readiness(events) == (
        False,
        ("obligation:open",),
    )
    assert _host_target_report_readiness([]) is None


def test_counts_are_wording_independent() -> None:
    assert _count_finding_entries("#### 1. 任意标题\n#### 2) 另一个标题\n") == 2
    # a sub-section heading is not an entry: counting it would mask a dropped row
    assert _count_finding_entries("### 已确认漏洞\n#### 1. 标题\n") == 1
    assert _count_finding_entries("1. 标题\n2、标题\n") == 2
    table = "| a | b |\n| --- | --- |\n| 1 | 2 |\n| 3 | 4 |\n"
    assert _count_listed_items(table) == 2
    assert _count_listed_items("- one\n- two\n- three\n") == 3
    assert _count_listed_items("some prose only\n") == 0


def test_coverage_gap_is_reported_per_section() -> None:
    gaps = _coverage_gaps(
        _COMPLETE_REPORT_ZH,
        findings_heading="## 漏洞发现",
        observations_heading="## 攻击面观测",
        expected_findings=3,  # one more than the prose has
        expected_observations=2,
    )
    assert "漏洞发现" in gaps and "3" in gaps
    assert "攻击面观测" not in gaps


def test_coverage_comment_is_required() -> None:
    provider = _FakeProvider(_COMPLETE_REPORT_ZH)  # complete prose, no coverage comment
    with pytest.raises(ValueError) as excinfo:
        _report_writer_full_markdown(provider, _dossier(), "results", "zh-CN")
    assert "自报覆盖" in str(excinfo.value)
    assert provider.calls == 3, "the writer must get the feedback retries"


def test_missing_entry_is_fed_back_and_blocks_acceptance() -> None:
    two_findings_but_one_entry = _COMPLETE_REPORT_ZH.replace(
        "#### 2. 存储型 XSS 候选（/guestbook）\n- 目标：http://app.test/guestbook\n\n",
        "",
    )
    provider = _FakeProvider(
        two_findings_but_one_entry + "<!-- coverage: confirmed=1 candidate=1 -->\n"
    )
    with pytest.raises(ValueError) as excinfo:
        _report_writer_full_markdown(provider, _dossier(), "results", "zh-CN")
    assert "漏洞发现" in str(excinfo.value)


def test_dropped_observation_is_fed_back() -> None:
    one_observation = _COMPLETE_REPORT_ZH.replace(
        "| Apache Detection | technology | http://app.test/ |  | 指纹 | 需要时取实证 |\n",
        "",
    )
    provider = _FakeProvider(one_observation + "<!-- coverage: confirmed=1 candidate=1 -->\n")
    with pytest.raises(ValueError) as excinfo:
        _report_writer_full_markdown(provider, _dossier(), "results", "zh-CN")
    assert "攻击面观测" in str(excinfo.value)


def test_complete_report_is_accepted_with_rewritten_titles() -> None:
    provider = _FakeProvider(
        _COMPLETE_REPORT_ZH + "<!-- coverage: confirmed=1 candidate=1 -->\n"
    )
    markdown = _report_writer_full_markdown(provider, _dossier(), "results", "zh-CN")
    assert "SQL 注入" in markdown
    assert provider.calls == 1


def test_internal_identifiers_are_scrubbed_without_dropping_model_body() -> None:
    leaked = _COMPLETE_REPORT_ZH.replace(
        "范围。\n",
        "范围。本报告关联 eng_r113_demo、ENG_、task.demo及 ev_tool_demo123；完整内容保留。\n",
        1,
    ) + "<!-- coverage: confirmed=1 candidate=1 -->\n"
    provider = _FakeProvider(leaked)

    markdown = _report_writer_full_markdown(provider, _dossier(), "results", "zh-CN")

    assert "eng_r113_demo" not in markdown
    assert "ENG_" not in markdown
    assert "ev_tool_demo123" not in markdown
    assert "完整内容保留" in markdown
    assert "证据资料" in markdown


def test_platform_assembled_report_title_is_also_scrubbed() -> None:
    dossier = _dossier(confirmed=1, candidates=1, observations=3)
    dossier["project_name"] = "eng_r113_demo"
    dossier["operator_objective"] = "Test the authorized application."
    dossier["poc_available"] = True
    dossier["timeline_available"] = True

    markdown = _report_writer_full_markdown(
        _BatchedSchemaProvider(), dossier, "results", "zh-CN"
    )

    assert not markdown.startswith("# eng_r113_demo")
    assert "eng_r113_demo" not in markdown


def test_confirmed_report_cannot_also_claim_there_are_no_confirmed_findings() -> None:
    dossier = _dossier()
    dossier.update(
        {
            "operator_objective": "Test the authorized application.",
            "poc_available": True,
            "timeline_available": True,
        }
    )
    contradictory = _COMPLETE_REPORT_ZH.replace(
        "范围。\n",
        "范围。所提供事实中未包含已确认结论，也未提供单独的任务目标说明。\n",
    ) + "<!-- coverage: confirmed=1 candidate=1 -->\n"
    provider = _FakeProvider(contradictory)

    with pytest.raises(ValueError) as excinfo:
        _report_writer_full_markdown(provider, dossier, "results", "zh-CN")

    assert "已确认发现" in str(excinfo.value)
    assert provider.calls == 3


def test_empty_judgement_label_before_positive_counts_is_normalized() -> None:
    markdown = app_module._sanitize_report_internal_identifiers(
        "## 判定概览\n没有判定：已确认 14 条结论，全部附有证据。\n"
    )

    assert "没有判定" not in markdown
    gaps = app_module._report_semantic_gaps(
        markdown,
        confirmed_total=14,
        has_operator_objective=False,
        has_poc=False,
        has_timeline=False,
    )
    assert not any("零确认" in gap for gap in gaps)


def test_report_semantic_guard_rejects_paraphrased_scope_denials() -> None:
    gaps = app_module._report_semantic_gaps(
        (
            "## 范围与授权\n"
            "项目任务目标未提供；单任务补充说明为空，未提供更细粒度的任务级范围描述。\n"
            "所提供的背景信息中未包含已确认的漏洞结论，因此本节不声明任何确认结果。\n"
            "## 测试方法与限制\n"
            "本次未提供证明通道，故不展示或推断 PoC、利用链及超出记录的影响。\n"
            "事实中亦未提供风险评级或 CVSS 依据，报告不自行赋值。\n"
            "CVSS 3.1：8.8；风险等级：高。\n"
        ),
        confirmed_total=9,
        has_operator_objective=True,
        has_poc=True,
        has_timeline=True,
    )

    assert any("零确认" in gap for gap in gaps)
    assert any("任务目标" in gap for gap in gaps)
    assert any("PoC" in gap for gap in gaps)
    assert any("不自行评级" in gap for gap in gaps)


def test_report_safety_boundary_matches_the_effective_risk_mode() -> None:
    open_mode = "\n".join(_safety_boundary("zh-CN", risk_mode="open_mode"))
    manual = "\n".join(_safety_boundary("zh-CN", risk_mode="manual_review"))
    safe = "\n".join(_safety_boundary("zh-CN", risk_mode="safe_mode"))

    assert "完全放开模式" in open_mode
    assert "人工确认把关" not in open_mode
    assert "人工审核模式" in manual
    assert "安全模式" in safe


def test_remediation_can_name_a_candidate_without_poc() -> None:
    gaps = app_module._report_semantic_gaps(
        "## 修复建议汇总\n候选发现未提供 PoC，先补充证据再修复。\n",
        confirmed_total=1,
        has_operator_objective=False,
        has_poc=True,
        has_timeline=False,
    )

    assert not any("PoC" in gap for gap in gaps)


def test_candidate_verification_wording_does_not_deny_confirmed_findings() -> None:
    gaps = app_module._report_semantic_gaps(
        (
            "## 漏洞发现\n"
            "### 已确认漏洞\n"
            "#### 1. SQL 注入\n"
            "- **影响/描述**：已通过请求差异与数据回读确认。\n"
            "### 候选发现与观察\n"
            "#### 2. 命令执行候选\n"
            "- **影响/描述**：未验证，不能据此认定为已确认漏洞。\n"
            "## 修复建议汇总\n"
            "按证据修复。\n"
        ),
        confirmed_total=1,
        has_operator_objective=False,
        has_poc=False,
        has_timeline=False,
    )

    assert not any("零确认" in gap for gap in gaps)


def test_unexecuted_section_wording_does_not_deny_confirmed_findings() -> None:
    gaps = app_module._report_semantic_gaps(
        "未执行，也不影响其他章节已列示的 11 条已确认发现。\n",
        confirmed_total=11,
        has_operator_objective=False,
        has_poc=False,
        has_timeline=False,
    )

    assert not any("零确认" in gap for gap in gaps)


def test_missing_single_mission_scope_does_not_deny_project_objective() -> None:
    gaps = app_module._report_semantic_gaps(
        "本项目任务目标已执行；单任务目标与补充说明为空。\n",
        confirmed_total=1,
        has_operator_objective=True,
        has_poc=False,
        has_timeline=False,
    )

    assert not any("任务目标缺失" in gap for gap in gaps)


def test_supplying_project_objective_after_missing_mission_scope_is_not_a_denial() -> None:
    gaps = app_module._report_semantic_gaps(
        "未提供单独的任务目标，项目任务目标是测试授权应用。\n",
        confirmed_total=1,
        has_operator_objective=True,
        has_poc=False,
        has_timeline=False,
    )

    assert not any("任务目标缺失" in gap for gap in gaps)


def test_any_section_denying_self_assessment_is_retried_when_confirmations_exist() -> None:
    gaps = app_module._report_semantic_gaps(
        "事实未给出评级，报告不自行评级。\n",
        confirmed_total=1,
        has_operator_objective=False,
        has_poc=False,
        has_timeline=False,
    )

    assert any("不自行评级" in gap for gap in gaps)


def test_report_writer_rules_require_evidence_based_assessment_instead_of_denial() -> None:
    rules = app_module._REPORT_WRITER_STABLE_RULES

    assert "derive it from the cited evidence" in rules
    assert "never claim the report does not assess risk" in rules
    assert "If no rating was stated, say so" not in rules


def test_narrative_batch_is_given_every_section_and_truth_fact() -> None:
    dossier = _dossier(confirmed=1, candidates=1, observations=3)
    dossier["verified_findings"][0].update(
        {
            "risk_level": "high",
            "impact": "An attacker reads application data.",
            "poc": "GET /search?id=1%27",
            "remediation": "Use parameterized queries.",
        }
    )
    dossier["scope"] = {
        "title": "Truth-context test",
        "allowed_roots": ["http://app.test/"],
        "objectives": "Test the authorized application.",
    }
    provider = _BatchedSchemaProvider()

    _report_writer_full_markdown(provider, dossier, "results", "zh-CN")

    prompts = [str(call[-1].get("content") or "") for call in provider.calls]
    prompt = next(prompt for prompt in prompts if "全部叙述章节" in prompt)
    for section in ("执行摘要", "范围与授权", "测试方法与限制", "判定反馈", "修复建议汇总"):
        assert section in prompt
    assert "项目任务目标" in prompt
    assert "确认发现数" in prompt
    assert "PoC状态" in prompt
    assert "执行时间线" in prompt
    assert "硬性事实锁定" in prompt


def test_batched_results_include_execution_integrity_section_and_exact_reason() -> None:
    reason = "Port could not be cast to integer value as '9100$u'"
    dossier = _dossier(observations=4)
    dossier["execution_integrity_rows"] = [
        {
            "run_id": "host-check",
            "host_terminal_status": "failed",
            "failure_owner": "agent_runtime",
            "terminal_reason": reason,
            "security_classification": "not_a_security_finding",
            "target_availability_conclusion": "no_target_impact_finding_recorded",
            "target_impact_finding_ids": [],
            "reporting_note": "runtime failure is not a target vulnerability",
        }
    ]
    provider = _BatchedSchemaProvider()

    markdown = _report_writer_full_markdown(
        provider,
        dossier,
        "results",
        "zh-CN",
    )

    assert "## 执行完整性与目标影响" in markdown
    assert any(reason in str(message.get("content") or "") for call in provider.calls for message in call)


def test_one_contradictory_narrative_retries_the_structured_batch() -> None:
    class _BadScopeOnceProvider(_BatchedSchemaProvider):
        def __init__(self) -> None:
            super().__init__()
            self.bad_scope_responses = 0

        def chat(self, messages, temperature=0.1):  # noqa: ANN001
            prompt = str(messages[-1].get("content") or "")
            result = super().chat(messages, temperature=temperature)
            if "全部叙述章节" in prompt and self.bad_scope_responses == 0:
                self.bad_scope_responses += 1
                facts = json.JSONDecoder().raw_decode(
                    prompt.split("事实：\n", 1)[1].lstrip()
                )[0]
                bodies = {
                    label: "这是由模型撰写的章节正文。"
                    for label in facts
                }
                bodies["范围与授权"] = (
                    "项目任务目标未提供。所提供背景信息中未包含已确认的漏洞结论。"
                )
                result.message["content"] = json.dumps(
                    {"bodies": bodies},
                    ensure_ascii=False,
                )
            return result

    dossier = _dossier(confirmed=1, candidates=1, observations=3)
    dossier["scope"] = {
        "title": "Section retry test",
        "allowed_roots": ["http://app.test/"],
        "objectives": "Test the authorized application.",
    }
    dossier["verified_findings"][0]["poc"] = "GET /search?id=1%27"
    provider = _BadScopeOnceProvider()

    markdown = _report_writer_full_markdown(provider, dossier, "results", "zh-CN")

    assert "这是由模型撰写的章节正文" in markdown
    assert provider.bad_scope_responses == 1
    scope_prompts = [
        str(call[-1].get("content") or "")
        for call in provider.calls
        if "全部叙述章节" in str(call[-1].get("content") or "")
    ]
    assert len(scope_prompts) == 2
    assert "上一轮输出不合格" in scope_prompts[1]


def test_writer_model_usage_reaches_the_engagement_ledger() -> None:
    class _UsageProvider:
        def chat(self, messages, temperature=0.1):  # noqa: ANN001 - mirrors the provider API
            return SimpleNamespace(
                message={"content": _COMPLETE_REPORT_ZH + "<!-- coverage: confirmed=1 candidate=1 -->\n"},
                usage={"prompt_tokens": 100, "completion_tokens": 20, "cached_prompt_tokens": 80},
            )

    calls: list[dict] = []

    markdown = _report_writer_full_markdown(
        _UsageProvider(),
        _dossier(),
        "results",
        "zh-CN",
        usage_sink=calls.append,
        provider_name="zhipu",
        model_name="glm-5.3-flash",
    )

    assert "SQL 注入" in markdown
    assert len(calls) == 1
    assert calls[0]["worker_kind"] == "report_writer"
    assert calls[0]["provider"] == "zhipu"
    assert calls[0]["model"] == "glm-5.3-flash"
    assert calls[0]["report_kind"] == "results"
    assert calls[0]["usage"]["prompt_tokens"] == 100
    assert calls[0]["duration_ms"] >= 0


def test_english_batched_report_keeps_execution_integrity_heading() -> None:
    dossier = _dossier(confirmed=2, candidates=2, observations=2)
    dossier["execution_integrity_rows"] = [
        {
            "host_terminal_status": "finished",
            "failure_owner": "none",
            "terminal_reason": "completed",
            "security_classification": "not_a_security_finding",
        }
    ]

    provider = _BatchedSchemaProvider()
    markdown = _report_writer_full_markdown(
        provider,
        dossier,
        "results",
        "en-US",
    )

    assert "## Execution Integrity & Target Impact" in markdown
    assert len(provider.calls) > 1


def test_report_required_headings_are_the_rendered_canonical_headings() -> None:
    required = _report_writer_required_headings(
        "results",
        "en-US",
        include_execution_integrity=True,
    )

    assert "## Execution Integrity & Target Impact" in required
    assert "## Execution Integrity and Target Impact" not in required


def test_reasoning_only_stream_recovers_through_non_stream_completion() -> None:
    class _ReasoningOnlyStreamProvider:
        def __init__(self) -> None:
            self.stream_calls = 0
            self.chat_calls = 0

        def chat_stream(self, messages, temperature=0.1):  # noqa: ANN001
            self.stream_calls += 1
            yield SimpleNamespace(
                content="",
                reasoning="internal reasoning only",
                tool_call_deltas=(),
                usage={"prompt_tokens": 100, "completion_tokens": 80},
                done=False,
                result=None,
            )
            yield SimpleNamespace(
                content="",
                reasoning="",
                tool_call_deltas=(),
                usage={},
                done=True,
                result=None,
            )

        def chat(self, messages, temperature=0.1):  # noqa: ANN001
            self.chat_calls += 1
            return SimpleNamespace(
                message={
                    "content": (
                        _COMPLETE_REPORT_ZH
                        + "<!-- coverage: confirmed=1 candidate=1 -->\n"
                    )
                },
                usage={
                    "prompt_tokens": 120,
                    "completion_tokens": 40,
                    "cached_prompt_tokens": 20,
                },
            )

    calls: list[dict] = []
    provider = _ReasoningOnlyStreamProvider()

    markdown = _report_writer_full_markdown(
        provider,
        _dossier(),
        "results",
        "zh-CN",
        usage_sink=calls.append,
    )

    assert "SQL 注入" in markdown
    assert provider.stream_calls == 1
    assert provider.chat_calls == 1
    assert calls[0]["stream_recovery"] is True
    assert calls[0]["usage"]["completion_tokens"] == 120
    assert calls[0]["usage"]["prompt_tokens"] == 220


def test_writer_report_kinds_share_a_stable_cache_prefix() -> None:
    captured: list[list[dict]] = []

    class _CapturingProvider:
        def chat(self, messages, temperature=0.1):  # noqa: ANN001 - provider API
            captured.append([dict(item) for item in messages])
            return SimpleNamespace(message={"content": ""}, usage={})

    for kind in ("results", "audit"):
        with pytest.raises(ValueError):
            _report_writer_full_markdown(_CapturingProvider(), _dossier(), kind, "zh-CN")

    assert captured[0][0] == captured[1][0]
    assert captured[0][1] == captured[1][1]
    assert captured[0][2] != captured[1][2]


def test_report_writer_dispatch_can_target_project_reports_only() -> None:
    request = AgentRuntimeDispatchRequest(include_mission_reports=False)

    assert request.include_mission_reports is False


def test_startup_reconciliation_marks_dead_direct_writer_task_deferred(
    monkeypatch,
) -> None:
    task = SimpleNamespace(
        task_id="task.report.writer.stale",
        worker_kind="report_writer",
        status="running",
        metadata={"report_writer_direct_launch": True},
    )
    engagement = SimpleNamespace(engagement_id="eng-stale-report")
    emitted: list[dict] = []
    runtime = SimpleNamespace(
        active_store=SimpleNamespace(list_engagements=lambda: (engagement,)),
        active_model_config_store=object(),
        report_writer_single_flight_guard=__import__("threading").RLock(),
    )
    monkeypatch.setattr(
        app_module,
        "current_engagement_agent_runtime",
        lambda *_args, **_kwargs: SimpleNamespace(tasks=(task,)),
    )
    monkeypatch.setattr(
        app_module,
        "emit_control_plane_event",
        lambda _store, _engagement_id, **kwargs: emitted.append(kwargs),
    )

    app_module._reconcile_interrupted_report_writer_tasks(runtime=runtime)

    assert emitted[0]["payload"]["task_id"] == task.task_id
    assert emitted[0]["payload"]["update"]["status"] == "deferred"
    assert emitted[0]["payload"]["update"]["metadata"]["retryable"] is True


def test_startup_reconciliation_does_not_kill_a_writer_launched_after_startup() -> None:
    cutoff = datetime.now(timezone.utc)
    task = SimpleNamespace(
        task_id="task.report.writer.live",
        worker_kind="report_writer",
        status="running",
        created_at=(cutoff + timedelta(seconds=1)).isoformat(),
        metadata={"report_writer_direct_launch": True},
    )
    engagement = SimpleNamespace(engagement_id="eng-live-report")
    emitted: list[dict] = []
    runtime = SimpleNamespace(
        active_store=SimpleNamespace(list_engagements=lambda: (engagement,)),
        active_model_config_store=object(),
        report_writer_single_flight_guard=__import__("threading").RLock(),
    )
    import netsec_control_plane.app as app_module

    original_runtime = app_module.current_engagement_agent_runtime
    original_emit = app_module.emit_control_plane_event
    app_module.current_engagement_agent_runtime = (
        lambda *_args, **_kwargs: SimpleNamespace(tasks=(task,))
    )
    app_module.emit_control_plane_event = (
        lambda _store, _engagement_id, **kwargs: emitted.append(kwargs)
    )
    try:
        app_module._reconcile_interrupted_report_writer_tasks(
            runtime=runtime,
            created_before=cutoff,
        )
    finally:
        app_module.current_engagement_agent_runtime = original_runtime
        app_module.emit_control_plane_event = original_emit

    assert emitted == []


def test_writer_streams_long_reports_and_records_usage() -> None:
    class _StreamingProvider:
        def chat_stream(self, messages, temperature=0.1):  # noqa: ANN001 - provider API
            complete = "# 演示项目 测试报告\n\n" + _COMPLETE_REPORT_ZH + "<!-- coverage: confirmed=1 candidate=1 -->\n"
            yield SimpleNamespace(content="# 演示项目 测试报告\n\n")
            yield SimpleNamespace(content=_COMPLETE_REPORT_ZH)
            yield SimpleNamespace(
                content="",
                usage={"prompt_tokens": 100, "completion_tokens": 20, "cached_prompt_tokens": 80},
                done=True,
                result=SimpleNamespace(
                    message={"content": complete},
                    usage={"prompt_tokens": 100, "completion_tokens": 20, "cached_prompt_tokens": 80},
                ),
            )

    calls: list[dict] = []
    markdown = _report_writer_full_markdown(
        _StreamingProvider(),
        _dossier(),
        "results",
        "zh-CN",
        usage_sink=calls.append,
        provider_name="zhipu",
        model_name="glm-5.3-flash",
    )

    assert "SQL 注入" in markdown
    assert calls[0]["usage"]["prompt_tokens"] == 100
    assert calls[0]["usage"]["cached_prompt_tokens"] == 80


def test_large_report_is_composed_from_bounded_section_and_row_calls() -> None:
    provider = _BatchedSchemaProvider()
    dossier = _dossier(confirmed=3, candidates=12, observations=1)

    markdown = _report_writer_full_markdown(
        provider,
        dossier,
        "results",
        "zh-CN",
        output_token_limit=16384,
    )

    assert "<!-- coverage: confirmed=3 candidate=12 -->" in markdown
    assert markdown.count("#### ") == 15
    # All narrative sections share one structured call, while findings remain
    # bounded: two confirmed batches and three candidate batches.
    # Structured observations are projected from recorded facts without a
    # model round trip.
    assert len(provider.calls) == 6


@pytest.mark.parametrize("kind", ["results", "audit"])
def test_batched_english_report_uses_english_section_headings(kind: str) -> None:
    provider = _BatchedSchemaProvider()

    markdown = _report_writer_full_markdown(
        provider,
        _dossier(confirmed=3, candidates=3, observations=1),
        kind,
        "en-US",
        output_token_limit=16384,
    )

    if kind == "results":
        assert "## Executive Summary" in markdown
        assert "## Vulnerability Findings" in markdown
        assert "## 执行摘要" not in markdown
    else:
        assert "## Process Overview" in markdown
        assert "## Agent Actions & Audit Events" in markdown
        assert "## 过程概述" not in markdown


def test_exhausted_section_is_retried_instead_of_aborting_the_report() -> None:
    class _ExhaustConfirmedOnceProvider(_BatchedSchemaProvider):
        def __init__(self) -> None:
            super().__init__()
            self.exhausted = False

        def chat(self, messages, temperature=0.1):  # noqa: ANN001
            prompt = str(messages[-1].get("content") or "")
            result = super().chat(messages, temperature=temperature)
            if not self.exhausted and "待写发现" in prompt and "已确认" in prompt:
                self.exhausted = True
                result.message["content"] = "#### 1. truncated"
                result.usage = {"completion_tokens": 3000}
            return result

    provider = _ExhaustConfirmedOnceProvider()
    markdown = _report_writer_full_markdown(
        provider,
        _dossier(confirmed=1, candidates=1, observations=3),
        "results",
        "zh-CN",
        output_token_limit=2000,
    )

    assert provider.exhausted is True
    assert "<!-- coverage: confirmed=1 candidate=1 -->" in markdown
    retry_prompts = [
        str(call[-1].get("content") or "")
        for call in provider.calls
        if "上一轮达到输出上限" in str(call[-1].get("content") or "")
    ]
    assert len(retry_prompts) == 1


def test_confirmed_finding_rejects_risk_label_in_cvss_vector_slot() -> None:
    class _RiskLabelAsVectorProvider(_BatchedSchemaProvider):
        def chat(self, messages, temperature=0.1):  # noqa: ANN001
            result = super().chat(messages, temperature=temperature)
            content = str(result.message.get("content") or "")
            if "CVSS:3.1/" in content:
                result.message["content"] = content.replace(
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    "中",
                )
            return result

    provider = _RiskLabelAsVectorProvider()
    with pytest.raises(ValueError) as excinfo:
        _report_writer_full_markdown(
            provider,
            _dossier(confirmed=1, candidates=4, observations=1),
            "results",
            "zh-CN",
            output_token_limit=16384,
        )

    assert "括号内不能写风险等级" in str(excinfo.value)
    assert len(provider.calls) >= 3


def test_confirmed_finding_cannot_deny_its_own_risk_assessment() -> None:
    class _DenyingRiskProvider(_BatchedSchemaProvider):
        def __init__(self) -> None:
            super().__init__()
            self.injected = False

        def chat(self, messages, temperature=0.1):  # noqa: ANN001
            result = super().chat(messages, temperature=temperature)
            content = str(result.message.get("content") or "")
            if not self.injected and "待写发现" in str(messages[-1].get("content") or "") and "CVSS:3.1/" in content:
                self.injected = True
                result.message["content"] = content.replace(
                    "- **影响/描述**：",
                    "- **影响/描述**：事实未给出评级，报告不自行赋值。\n",
                    1,
                )
            return result

    provider = _DenyingRiskProvider()
    markdown = _report_writer_full_markdown(
        provider,
        _dossier(confirmed=1, candidates=1, observations=3),
        "results",
        "zh-CN",
    )

    assert provider.injected is True
    assert "报告不自行赋值" not in markdown


def test_confirmed_cvss_score_and_vector_are_normalized_without_inventing_content() -> None:
    class _LooseCvssProvider(_BatchedSchemaProvider):
        def chat(self, messages, temperature=0.1):  # noqa: ANN001
            result = super().chat(messages, temperature=temperature)
            content = str(result.message.get("content") or "")
            if "CVSS:3.1/" in content:
                result.message["content"] = content.replace(
                    "7.5（CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H）",
                    "7.5；向量：AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                )
            return result

    markdown = _report_writer_full_markdown(
        _LooseCvssProvider(),
        _dossier(confirmed=1, candidates=1, observations=3),
        "results",
        "zh-CN",
    )

    assert "7.5（CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H）" in markdown


def test_invalid_confirmed_cvss_vector_is_repaired_only_in_that_finding_call() -> None:
    provider = _RepairingVectorProvider()

    markdown = _report_writer_full_markdown(
        provider,
        _dossier(confirmed=1, candidates=4, observations=1),
        "results",
        "zh-CN",
        output_token_limit=16384,
    )

    assert "<!-- coverage: confirmed=1 candidate=4 -->" in markdown
    assert "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" in markdown
    finding_prompts = [
        str(call[-1].get("content") or "")
        for call in provider.calls
        if "待写发现" in str(call[-1].get("content") or "")
    ]
    assert len(finding_prompts) >= 2
    assert any("CVSS 3.1 向量必须包含完整基础指标序列" in prompt for prompt in finding_prompts)


def test_exhausted_one_shot_switches_to_batches_without_repeating_the_prompt() -> None:
    provider = _BatchedSchemaProvider(exhaust_first_completion=True)

    markdown = _report_writer_full_markdown(
        provider,
        _dossier(),
        "results",
        "zh-CN",
        output_token_limit=16384,
    )

    assert "<!-- coverage: confirmed=1 candidate=1 -->" in markdown
    first_prompt = provider.calls[0][-1]["content"]
    assert all(call[-1]["content"] != first_prompt for call in provider.calls[1:])
    assert len(provider.calls) > 1


def test_provider_failure_after_retries_is_a_report_error_not_unbound_markdown() -> None:
    class _TimeoutProvider:
        def __init__(self) -> None:
            self.calls = 0

        def chat(self, messages, temperature=0.1):  # noqa: ANN001 - mirrors the provider API
            self.calls += 1
            raise TimeoutError("model read timed out")

    provider = _TimeoutProvider()
    with pytest.raises(ValueError) as excinfo:
        _report_writer_full_markdown(provider, _dossier(), "results", "zh-CN")
    assert "模型调用失败" in str(excinfo.value)
    assert provider.calls == 3
