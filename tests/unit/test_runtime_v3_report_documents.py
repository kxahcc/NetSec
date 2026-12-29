from __future__ import annotations

import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.runtime_v3_product_models import (  # noqa: E402
    ProjectDeliveryOutcome,
    ProjectFinding,
    ProjectRunBrief,
    ProjectScopeSnapshot,
)
from netsec_control_plane.runtime_v3_report_documents import (  # noqa: E402
    ModelAuthoredReport,
    build_report_documents,
    load_model_deliverables,
    sanitize_model_deliverable,
)
from netsec_control_plane.runtime_v3_report_models import (  # noqa: E402
    ConfirmedFindingsReportBlock,
    CoverageReportBlock,
    LimitationsReportBlock,
    ProjectDossierView,
    ProjectScopeReportBlock,
    ProofChainView,
    ProofEvidenceNode,
    ProofVerdictNode,
    ReportLimitationItem,
    RunReportDetailView,
    RunSummaryReportBlock,
)


NOW = datetime(2026, 12, 20, 9, 0, tzinfo=timezone.utc)
PROJECT_ID = "proj-secret-123"
RUN_ID = "v3-0123456789abcdef0123456789abcdef"
FINDING_ID = "finding-0123456789abcdef01234567"
EVIDENCE_ID = "evidence-abcdef0123456789abcdef01"
ACCEPTED_FLAG = "HTB{verified_contract_flag}"


def _assert_no_internal_surface(text: str) -> None:
    assert "workspace://" not in text
    assert "runtime-v3-workspaces" not in text
    assert "[REDACTED]" not in text
    assert not re.search(r"(?<![A-Za-z0-9_])b['\"]", text)
    assert not re.search(r"\b[a-f0-9]{40,64}\b", text, re.IGNORECASE)
    assert PROJECT_ID not in text
    assert RUN_ID not in text
    assert FINDING_ID not in text
    assert EVIDENCE_ID not in text


def test_sanitize_model_deliverable_removes_internal_surface_and_preserves_formatting() -> None:
    candidate = "HTB{candidate_flag}"
    markdown = f"""# CTF Writeup: Permutation-based Diffie-Hellman

Flag {ACCEPTED_FLAG}. Candidate {candidate}.
This evidence-backed analysis is task-specific and workspace-scoped.
Evidence {EVIDENCE_ID} and claim claim-0123456789abcdef01234567 were supplied by run {RUN_ID}.
Workspace /home/kali/netsec/runtime/runtime-v3-workspaces/task-1/reports and workspace://task-1.
Hash {'a' * 64} and content_sha256: {'b' * 64}
api_key="[REDACTED]" plus bytes b'\\x41\\x42'.

Inline math $g^a \\bmod p$ and display math:

$$\\sum_{{i=1}}^{{n}} i = \\frac{{n(n+1)}}{{2}}$$

| Step | Value |
| --- | --- |
| g | 5 |

```python
flag = "{ACCEPTED_FLAG}"
other = "{candidate}"
print(flag)
```

## Note
Evaluator accepted the submission before finalization.
"""

    title, body = sanitize_model_deliverable(
        markdown,
        language="en-US",
        profile="ctf_writeup",
        accepted_result=ACCEPTED_FLAG,
    )

    assert title == "CTF Writeup: Permutation-based Diffie-Hellman"
    assert ACCEPTED_FLAG in body
    assert candidate not in body
    assert "***" not in body
    assert "(unverified" not in body
    assert "(unverified candidate omitted)" not in body
    assert "evidence-backed analysis is task-specific and workspace-scoped" in body
    assert "$g^a \\bmod p$" in body
    assert "$$\\sum_{i=1}^{n} i = \\frac{n(n+1)}{2}$$" in body
    assert "| Step | Value |" in body
    assert "```python" in body
    assert "## Note" not in body
    assert "Evaluator accepted the submission" not in body
    _assert_no_internal_surface(body)


def test_load_model_deliverables_loads_bilingual_reports_safely(tmp_path: Path) -> None:
    workspace = tmp_path / "runtime-v3-workspaces"
    report_dir = workspace / "task-ctf" / "reports"
    report_dir.mkdir(parents=True)
    (report_dir / "permutation-dh.zh-CN.md").write_text(
        "# CTF 解题报告：Permutation-based Diffie-Hellman\n\n"
        "## 思路\n\n"
        f"使用 {EVIDENCE_ID} 得到 {ACCEPTED_FLAG}。\n\n"
        "公式 $p = 23$，以及：\n\n$$g^a \\bmod p$$\n\n"
        "| 参数 | 值 |\n| --- | --- |\n| p | 23 |\n",
        encoding="utf-8",
    )
    (report_dir / "permutation-dh.en-US.md").write_text(
        "# CTF Writeup: Permutation-based Diffie-Hellman\n\n"
        "## Approach\n\n"
        f"Recovered {ACCEPTED_FLAG} with evidence {EVIDENCE_ID}.\n\n"
        "Use $p = 23$ and:\n\n$$g^a \\bmod p$$\n\n"
        "```python\nprint(pow(5, 6, 23))\n```\n",
        encoding="utf-8",
    )
    (report_dir / "oversized.en-US.md").write_text("x" * (96 * 1024 + 1), encoding="utf-8")
    ignored_flag = "HTB{not_read}"
    (report_dir / "ignored.txt").write_text(ignored_flag, encoding="utf-8")
    for index, path in enumerate(report_dir.glob("*.md")):
        timestamp = 1_700_000_000 + index
        os.utime(path, (timestamp, timestamp))

    reports = load_model_deliverables(
        workspace,
        "task-ctf",
        profile="ctf_writeup",
        accepted_result=ACCEPTED_FLAG,
    )

    assert set(reports) == {"zh-CN", "en-US"}
    assert reports["zh-CN"].filename == "permutation-dh.zh-CN.md"
    assert reports["en-US"].filename == "permutation-dh.en-US.md"
    assert reports["zh-CN"].title == "CTF 解题报告：Permutation-based Diffie-Hellman"
    assert reports["en-US"].title == "CTF Writeup: Permutation-based Diffie-Hellman"
    assert "$p = 23$" in reports["en-US"].markdown
    assert "$$g^a \\bmod p$$" in reports["en-US"].markdown
    assert "```python\nprint(pow(5, 6, 23))\n```" in reports["en-US"].markdown
    assert ignored_flag not in reports["en-US"].markdown
    assert "### 思路" in reports["zh-CN"].markdown
    assert "### Approach" in reports["en-US"].markdown
    ctf_detail = _run_detail(
        task_type="ctf",
        objective="Recover the challenge flag.",
        delivery=_accepted_delivery(),
    )
    composed = {
        document.language: document
        for document in build_report_documents(
            ctf_detail,
            model_deliverables=reports,
        )
    }
    assert "### Approach" in composed["en-US"].markdown
    assert "#### Approach" not in composed["en-US"].markdown
    assert "### 思路" in composed["zh-CN"].markdown
    assert "#### 思路" not in composed["zh-CN"].markdown
    _assert_no_internal_surface(reports["zh-CN"].markdown)
    _assert_no_internal_surface(reports["en-US"].markdown)


def _run_detail(
    *,
    task_type: str,
    objective: str,
    delivery: ProjectDeliveryOutcome | None = None,
    chains: tuple[ProofChainView, ...] = (),
) -> RunReportDetailView:
    summary = RunSummaryReportBlock(
        block_id=f"run-summary:{RUN_ID}",
        order=0,
        availability="available",
        title_key="v43.reports.block.runSummary",
        title="Run summary",
        objective=objective,
        status="succeeded" if delivery and delivery.status == "accepted" else "partial",
        terminal_reason=delivery.terminal_reason if delivery else "budget_exhausted",
        task_type=task_type,
        agent_role="ctf-solver" if task_type == "ctf" else "web-pentester",
        target_context="lab",
        continuity_mode="single_run",
        environment_profile="kali-full",
        delivery_mode="evaluator" if delivery else "report",
        model_identity="test-model",
        provider_identity="test-provider",
        created_at=NOW,
        updated_at=NOW,
    )
    return RunReportDetailView(
        project_id=PROJECT_ID,
        run_id=RUN_ID,
        report_id=f"report-{RUN_ID}",
        status="final",
        generated_at=NOW,
        blocks=(summary,),
        proof_chains=chains,
        delivery_outcome=delivery,
    )


def _accepted_delivery(answer: str = ACCEPTED_FLAG) -> ProjectDeliveryOutcome:
    return ProjectDeliveryOutcome(
        run_id=RUN_ID,
        delivery_mode="evaluator",
        adapter_id="adapter-secret-id",
        status="accepted",
        answer_present=True,
        answer=answer,
        answer_sha256="c" * 64,
        submission_id="submission-secret-1",
        score=1.0,
        evaluator_message="Accepted by the official evaluator.",
        terminal_status="succeeded",
        terminal_reason="evaluator_accepted",
        sequence=9,
    )


def _verified_chain(index: int, value: str) -> ProofChainView:
    finding_id = f"finding-official-{index}"
    return ProofChainView(
        finding_id=finding_id,
        finding_title="",
        finding_summary="",
        verified_result=value,
        verified_result_source="official_evaluator:tsecbench-official",
        run_id=RUN_ID,
        complete=True,
        accepted_verdict_count=1,
    )


def test_build_report_documents_profiles_ctf_and_vulnerability_reports() -> None:
    ctf_detail = _run_detail(
        task_type="ctf",
        objective="Recover the shared secret and submit the accepted flag.",
        delivery=_accepted_delivery(),
    )
    deliverables = {
        "zh-CN": ModelAuthoredReport(
            language="zh-CN",
            filename="permutation-dh.zh-CN.md",
            title="CTF 解题报告：Permutation-based Diffie-Hellman",
            markdown=(
                "## 思路\n\n"
                "利用中间人交换得到共享密钥，再计算 $g^{ab} \\bmod p$。\n\n"
                "```python\nsecret = pow(g, a * b, p)\n```\n\n"
                f"确认 flag 为 `{ACCEPTED_FLAG}`，旧引用 {EVIDENCE_ID} 不应出现。\n"
            ),
        ),
        "en-US": ModelAuthoredReport(
            language="en-US",
            filename="permutation-dh.en-US.md",
            title="CTF Writeup: Permutation-based Diffie-Hellman",
            markdown=(
                "## Approach\n\n"
                "Recover the shared secret and compute $g^{ab} \\bmod p$.\n\n"
                "| Input | Meaning |\n| --- | --- |\n| g | generator |\n\n"
                f"Accepted result: `{ACCEPTED_FLAG}`. Internal {EVIDENCE_ID} is removed.\n"
            ),
        ),
    }
    ctf_docs = {
        document.language: document
        for document in build_report_documents(
            ctf_detail,
            model_deliverables=deliverables,
        )
    }
    assert ctf_docs["zh-CN"].title.startswith("CTF 解题报告（WP）：")
    assert ctf_docs["en-US"].title == "CTF Writeup: Permutation-based Diffie-Hellman"
    assert "## 已验证结果" in ctf_docs["zh-CN"].markdown
    assert "## 题目概述" in ctf_docs["zh-CN"].markdown
    assert "## 解题分析" in ctf_docs["zh-CN"].markdown
    assert "$g^{ab} \\bmod p$" in ctf_docs["zh-CN"].markdown
    assert "```python" in ctf_docs["zh-CN"].markdown
    assert "| Input | Meaning |" in ctf_docs["en-US"].markdown
    assert ACCEPTED_FLAG in ctf_docs["zh-CN"].markdown
    assert ACCEPTED_FLAG in ctf_docs["en-US"].markdown
    assert "submission-secret-1" not in ctf_docs["zh-CN"].markdown
    assert "。" not in ctf_docs["en-US"].markdown
    assert "，" not in ctf_docs["en-US"].markdown
    _assert_no_internal_surface(ctf_docs["zh-CN"].markdown)
    _assert_no_internal_surface(ctf_docs["en-US"].markdown)

    chain = ProofChainView(
        finding_id=FINDING_ID,
        finding_title="Stored XSS in profile editor",
        finding_summary=(
            "The profile editor stores and renders attacker-controlled HTML without encoding. "
            "Risk: High. An authenticated user may execute script in another user's session. "
            "Remediation: Encode output, sanitize HTML and enforce a restrictive Content-Security-Policy."
        ),
        run_id=RUN_ID,
        complete=True,
        accepted_verdict_count=1,
        evidence=(
            ProofEvidenceNode(
                evidence_id=EVIDENCE_ID,
                kind="http_response",
                summary="The response echoed an unsanitized script payload.",
                target="https://app.example.test/profile",
            ),
        ),
        verdicts=(
            ProofVerdictNode(
                verdict_id="verdict-0123456789abcdef01234567",
                claim_id="claim-0123456789abcdef01234567",
                canonical_finding_id=FINDING_ID,
                status="accepted",
                reason="The stored payload was observed in the rendered page.",
                evidence_ids=(EVIDENCE_ID,),
                verifier_id="judge-secret",
                created_at=NOW,
            ),
        ),
    )
    vuln_detail = _run_detail(
        task_type="web",
        objective="Assess the authorized profile page for stored XSS.",
        delivery=_accepted_delivery("assessment_accepted"),
        chains=(chain,),
    )
    vuln_docs = {
        document.language: document
        for document in build_report_documents(vuln_detail)
    }
    en = vuln_docs["en-US"].markdown
    zh = vuln_docs["zh-CN"].markdown
    assert "## Executive Summary" in en
    assert "## Confirmed Findings Overview" in en
    assert "## Detailed Assessment and Analysis" in en
    assert "## Validation" in en
    assert "## Limitations and Follow-up" in en
    assert "Stored XSS in profile editor" in en
    assert "Risk assessment" in en and "High" in en
    assert "PoC / validation highlights" in en
    assert "Remediation" in en and "Content-Security-Policy" in en
    assert "https://app.example.test/profile" in en
    assert "## 执行摘要" in zh
    assert "## 确认发现概览" in zh
    assert "## 详细评估与分析" in zh
    assert "风险评估" in zh
    assert "High" in zh
    assert "修复建议" in zh
    assert "。" not in en
    assert "，" not in en
    _assert_no_internal_surface(en)
    _assert_no_internal_surface(zh)


def test_partial_multi_flag_report_keeps_each_officially_confirmed_flag() -> None:
    first_flag = "flag{confirmed_partial_1}"
    second_flag = "flag{confirmed_partial_2}"
    detail = _run_detail(
        task_type="ctf",
        objective="Solve a multi-flag challenge and retain partial confirmation.",
        chains=(
            _verified_chain(1, first_flag),
            _verified_chain(2, second_flag),
        ),
    )

    documents = {
        document.language: document
        for document in build_report_documents(detail)
    }

    for language in ("zh-CN", "en-US"):
        markdown = documents[language].markdown
        assert first_flag in markdown
        assert second_flag in markdown
        assert "finding-official-" not in markdown
        assert "official_evaluator:tsecbench-official" not in markdown
        _assert_no_internal_surface(markdown)


def test_build_report_documents_hides_unverified_candidate_flags() -> None:
    candidate = "HTB{candidate_only}"
    rejected = ProjectDeliveryOutcome(
        run_id=RUN_ID,
        delivery_mode="evaluator",
        status="rejected",
        answer_present=True,
        answer=candidate,
        terminal_status="failed",
        terminal_reason="evaluator_rejected",
    )
    detail = _run_detail(
        task_type="ctf",
        objective="Recover the challenge flag.",
        delivery=rejected,
    )
    deliverables = {
        "zh-CN": ModelAuthoredReport(
            language="zh-CN",
            filename="rejected.zh-CN.md",
            title="CTF 解题报告：未通过",
            markdown=f"候选结果 {candidate} 尚未通过验证，需要继续分析。\n",
        ),
        "en-US": ModelAuthoredReport(
            language="en-US",
            filename="rejected.en-US.md",
            title="CTF Writeup: Rejected",
            markdown=f"The candidate {candidate} was not accepted.\n",
        ),
    }
    docs = build_report_documents(detail, model_deliverables=deliverables)
    for document in docs:
        assert candidate not in document.markdown
        assert "尚未通过" in document.markdown or "not accepted" in document.markdown
        assert "***" not in document.markdown
        assert "未验证候选结果已隐去" not in document.markdown
        assert "(unverified candidate omitted)" not in document.markdown
        _assert_no_internal_surface(document.markdown)


def test_build_project_dossier_documents_are_reader_facing_and_bilingual() -> None:
    scope = ProjectScopeSnapshot(
        snapshot_id="scope-secret-1",
        project_id=PROJECT_ID,
        title="Acme Web Review",
        allowed_roots=("https://app.example.test",),
        objectives="Review authentication and profile handling in the authorized lab.",
        roe_notes="Read-only checks except approved XSS validation.",
    )
    finding = ProjectFinding(
        record_id="record-secret-1",
        finding_id=FINDING_ID,
        run_id=RUN_ID,
        title="Stored XSS in profile editor",
        summary=(
            "Stored script execution was confirmed in the profile editor. "
            "Risk: High. Remediation: Encode output and enforce CSP."
        ),
        evidence_ids=(EVIDENCE_ID,),
        verdict_ids=("verdict-secret-1",),
        created_at=NOW,
    )
    run = ProjectRunBrief(
        run_id=RUN_ID,
        project_id=PROJECT_ID,
        title="Profile page security review",
        objective="Review profile page security.",
        task_type="web",
        status="succeeded",
    )
    blocks = (
        ProjectScopeReportBlock(
            block_id="project-scope:1",
            order=0,
            availability="available",
            title_key="v43.reports.block.projectScope",
            summary=scope.title,
            project_title=scope.title,
            allowed_roots=scope.allowed_roots,
            roe_notes=scope.roe_notes,
            risk_mode="manual_review",
            config_snapshot_id="projcfg_secret_value_12345678",
        ),
        CoverageReportBlock(
            block_id="coverage:1",
            order=1,
            availability="available",
            title_key="v43.reports.block.coverage",
            surfaces=("http", "workspace"),
            record_count=4,
            observed=3,
            unknown=1,
        ),
        ConfirmedFindingsReportBlock(
            block_id="findings:1",
            order=2,
            availability="available",
            title_key="v43.reports.block.confirmedFindings",
            findings=(finding,),
            delivery_outcomes=(_accepted_delivery(),),
        ),
        LimitationsReportBlock(
            block_id="limitations:1",
            order=3,
            availability="available",
            title_key="v43.reports.block.limitations",
            items=(ReportLimitationItem(code="coverage_not_recorded", severity="warning"),),
        ),
    )
    dossier = ProjectDossierView(
        dossier_id="dossier-secret-123",
        project_id=PROJECT_ID,
        title=scope.title,
        config_snapshot_id="projcfg_secret_value_12345678",
        scope_snapshot=scope,
        generated_at=NOW,
        status="partial",
        source_run_ids=(RUN_ID,),
        run_report_ids=(RUN_ID,),
        confirmed_finding_record_ids=("record-secret-1",),
        confirmed_findings=(finding,),
        proof_chains=(),
        runs=(run,),
        delivery_outcomes=(_accepted_delivery(),),
        blocks=blocks,
    )
    docs = {
        document.language: document
        for document in build_report_documents(dossier)
    }
    assert docs["zh-CN"].title == "安全评估交付卷宗：Acme Web Review"
    assert docs["en-US"].title == "Security Assessment Dossier: Acme Web Review"
    assert "## 执行摘要" in docs["zh-CN"].markdown
    assert "## 已验证交付结果" in docs["zh-CN"].markdown
    assert "## 确认发现" in docs["zh-CN"].markdown
    assert "## 限制与缺失项" in docs["zh-CN"].markdown
    assert "## 建议与下一步" in docs["zh-CN"].markdown
    assert "## Executive Summary" in docs["en-US"].markdown
    assert "## Verified Deliverables" in docs["en-US"].markdown
    assert "## Confirmed Findings" in docs["en-US"].markdown
    assert "## Limitations and Gaps" in docs["en-US"].markdown
    assert "## Priorities and Next Steps" in docs["en-US"].markdown
    assert ACCEPTED_FLAG in docs["zh-CN"].markdown
    assert ACCEPTED_FLAG in docs["en-US"].markdown
    assert "Stored XSS in profile editor" in docs["en-US"].markdown
    assert "Profile page security review" in docs["en-US"].markdown
    assert "submission-secret-1" not in docs["en-US"].markdown
    assert "projcfg_secret_value_12345678" not in docs["en-US"].markdown
    assert "。" not in docs["en-US"].markdown
    assert "，" not in docs["en-US"].markdown
    _assert_no_internal_surface(docs["zh-CN"].markdown)
    _assert_no_internal_surface(docs["en-US"].markdown)
