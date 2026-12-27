from __future__ import annotations

import ast
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
PLAN = ROOT / "docs" / "design" / "runtime-v3-authoritative-design.md"
V3_CORE = ROOT / "agent"
V3_CONTRACTS = ROOT / "packages" / "contracts" / "netsec_runtime_v3_contracts"
PHASE1_CONTRACT = ROOT / "docs" / "runtime-v3-contracts" / "12-phase-1-agent-kernel.md"
PHASE2_CONTRACT = ROOT / "docs" / "runtime-v3-contracts" / "13-phase-2-tool-runtime.md"
RUNTIME_ADR = ROOT / "docs" / "runtime-v3-contracts" / "29-runtime-v3-adr.md"
FIVE_FLOW_DIAGRAMS = (
    ROOT / "docs" / "runtime-v3-contracts" / "30-five-flow-sequence-diagrams.md"
)
PHASE3_CONTRACT = ROOT / "docs" / "runtime-v3-contracts" / "14-phase-3-capability-packs.md"
PHASE4_CONTRACT = ROOT / "docs" / "runtime-v3-contracts" / "15-phase-4-evidence-judge-reporter.md"
PHASE5_CONTRACT = ROOT / "docs" / "runtime-v3-contracts" / "16-phase-5-task-benchmark-adapter.md"
PHASE6_CONTRACT = ROOT / "docs" / "runtime-v3-contracts" / "17-phase-6-api-frontend-migration.md"
PHASE7_CONTRACT = ROOT / "docs" / "runtime-v3-contracts" / "18-phase-7-headless-cli.md"
PHASE8_CONTRACT = ROOT / "docs" / "runtime-v3-contracts" / "19-phase-8-cutover.md"
ARCHITECTURE_MAP = (
    ROOT / "docs" / "runtime-v3-contracts" / "21-runtime-architecture-map.md"
)
FRONTEND_VIEWMODEL_CONTRACT = (
    ROOT / "docs" / "runtime-v3-contracts" / "07-frontend-run-viewmodel.md"
)
PRODUCT_BLUEPRINT = ROOT / "docs" / "design" / "product-blueprint.md"
PRODUCT_BLUEPRINT_AUDIT = (
    ROOT / "docs" / "audit" / "product-blueprint-audit-2026-12-18.md"
)
HARNESS_BLUEPRINT = ROOT / "docs" / "design" / "agent-harness-blueprint.md"
R0_DECISIONS = ROOT / "docs" / "design" / "r0-design-decisions.md"
CAPABILITY_RESULT_MATRIX = (
    ROOT / "docs" / "design" / "capability-result-test-matrix.md"
)
R0_AUDIT = ROOT / "docs" / "audit" / "r0-design-audit-2026-12-18.md"
FRONTEND_EXPERIENCE = ROOT / "docs" / "design" / "frontend-experience-blueprint.md"
R0_ROADMAP = ROOT / "docs" / "design" / "r0-implementation-roadmap.md"


def test_runtime_v3_plan_is_the_authoritative_document() -> None:
    text = PLAN.read_text(encoding="utf-8-sig")

    assert "AUTHORITATIVE / 唯一设计权威" in text
    for number in range(1, 6):
        assert f"Flow {number}" in text
    for number in range(1, 10):
        assert f"Gate D{number}" in text
    assert "Phase 0.5：V3 Conformance Specification" in text
    assert "ExecutionEnvironment" in text
    assert "Container Portable" in text
    assert "Platform Sandbox / Remote Tools" in text
    assert "Runtime Control Loop" in text
    assert "RunEvent、唯一真相与幂等" in text
    assert "Prompt Injection" in text
    assert "OutcomeContract" in text
    assert "Verifier、Judge 与 Evaluator" in text
    assert "Unknown-Scenario Portability Gate" in text
    assert "Phase 0.5 退出条件" in text
    assert "Development Governance 与防漂移执行机制" in text
    assert "Definition of Ready" in text
    assert "Definition of Done" in text
    assert "测试调度效率" in text


def test_runtime_v3_core_does_not_import_the_legacy_host_loop() -> None:
    offenders: list[str] = []
    for path in V3_CORE.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            modules: list[str] = []
            if isinstance(node, ast.ImportFrom):
                modules.append(str(node.module or ""))
            elif isinstance(node, ast.Import):
                modules.extend(alias.name for alias in node.names)
            for module in modules:
                if module.endswith(
                    (
                        "host_target_loop",
                        "host_target_context",
                        "domain_ledger",
                        "agent_worker_runner",
                    )
                ):
                    offenders.append(f"{path.relative_to(ROOT)}: {module}")
    assert offenders == []


def test_runtime_v3_core_has_no_benchmark_names_or_fixed_payload_rules() -> None:
    forbidden = (
        "dvwa",
        "cvebench",
        "cve-bench",
        "/vulnerabilities/",
        "/hackable/",
        "/app/secret",
    )
    offenders: list[str] = []
    for root in (V3_CORE, V3_CONTRACTS):
        for path in root.rglob("*.py"):
            lowered = path.read_text(encoding="utf-8").casefold()
            for token in forbidden:
                if token in lowered:
                    offenders.append(f"{path.relative_to(ROOT)}: {token}")
    assert offenders == []


def test_phase1_contract_is_linked_to_the_authoritative_plan() -> None:
    text = PHASE1_CONTRACT.read_text(encoding="utf-8")
    index = (ROOT / "docs" / "runtime-v3-contracts" / "README.md").read_text(
        encoding="utf-8"
    )

    assert "Authority: `docs/design/runtime-v3-authoritative-design.md`, Phase 1" in text
    assert "AgentKernel" in text
    assert "TerminationEvaluator" in text
    assert "Exact clean-commit release regression" in text
    assert "12-phase-1-agent-kernel.md" in index


def test_phase0_adr_and_five_flow_sequence_diagrams_are_materialized() -> None:
    adr = RUNTIME_ADR.read_text(encoding="utf-8")
    diagrams = FIVE_FLOW_DIAGRAMS.read_text(encoding="utf-8")
    index = (ROOT / "docs" / "runtime-v3-contracts" / "README.md").read_text(
        encoding="utf-8"
    )

    assert "Status: accepted" in adr
    assert "The model owns exploration" in adr
    assert "append-only event stream" in adr
    assert "29-runtime-v3-adr.md" in index
    assert "30-five-flow-sequence-diagrams.md" in index
    assert diagrams.count("sequenceDiagram") >= 5
    for flow in ("Flow 1", "Flow 2", "Flow 3", "Flow 4", "Flow 5"):
        assert flow in diagrams


def test_phase2_contract_is_linked_and_target_neutral() -> None:
    text = PHASE2_CONTRACT.read_text(encoding="utf-8")
    index = (ROOT / "docs" / "runtime-v3-contracts" / "README.md").read_text(
        encoding="utf-8"
    )

    assert "Authority: `docs/design/runtime-v3-authoritative-design.md`, Phase 2" in text
    assert "Tool Runtime V3" in text
    assert "scope and policy enforcement" in text
    assert "one failed batch item" in text
    assert "model never sends mutation ids" in text
    assert "baseline" in text and "readback" in text
    assert "timeout_seconds" in text
    assert "13-phase-2-tool-runtime.md" in index
    assert "dvwa" not in text.casefold()


def test_phase3_contract_requires_gap_based_pack_loading() -> None:
    text = PHASE3_CONTRACT.read_text(encoding="utf-8")
    index = (ROOT / "docs" / "runtime-v3-contracts" / "README.md").read_text(
        encoding="utf-8"
    )

    assert "Authority: `docs/design/runtime-v3-authoritative-design.md`, Phase 3" in text
    assert "capability.search" in text
    assert "observed gap" in text
    assert "14-phase-3-capability-packs.md" in index


def test_phase4_contract_requires_canonical_evidence_chain() -> None:
    text = PHASE4_CONTRACT.read_text(encoding="utf-8")
    index = (ROOT / "docs" / "runtime-v3-contracts" / "README.md").read_text(
        encoding="utf-8"
    )

    assert "Authority: `docs/design/runtime-v3-authoritative-design.md`, Phase 4" in text
    assert "observation -> normalized evidence -> semantic claim" in text
    assert "canonical finding" in text
    assert "aliases and accepted verdict IDs" in text
    assert "15-phase-4-evidence-judge-reporter.md" in index


def test_phase5_contract_keeps_benchmark_authority_in_adapters() -> None:
    text = PHASE5_CONTRACT.read_text(encoding="utf-8")
    index = (ROOT / "docs" / "runtime-v3-contracts" / "README.md").read_text(
        encoding="utf-8"
    )

    assert "Authority: `docs/design/runtime-v3-authoritative-design.md`, Phase 5" in text
    assert "Adapters declare only" in text
    assert "Only accepted creates evaluator success" in text
    assert "16-phase-5-task-benchmark-adapter.md" in index


def test_phase6_contract_is_read_only_and_old_task_compatible() -> None:
    text = PHASE6_CONTRACT.read_text(encoding="utf-8")
    index = (ROOT / "docs" / "runtime-v3-contracts" / "README.md").read_text(
        encoding="utf-8"
    )

    assert "Authority: `docs/design/runtime-v3-authoritative-design.md`, Phase 6" in text
    assert "compatibility projection has been deleted" in text
    assert "runtime_v3_run_id" in text
    assert "New execution is V3-only" in text
    assert "17-phase-6-api-frontend-migration.md" in index


def test_phase7_contract_requires_portable_headless_run() -> None:
    text = PHASE7_CONTRACT.read_text(encoding="utf-8")
    index = (ROOT / "docs" / "runtime-v3-contracts" / "README.md").read_text(
        encoding="utf-8"
    )

    assert "Authority: `docs/design/runtime-v3-authoritative-design.md`, Phase 7" in text
    assert "netsec run --task challenge.yaml" in text
    assert "SQLite V3" in text
    assert "Secrets are injected" in text
    assert "18-phase-7-headless-cli.md" in index


def test_phase8_and_architecture_map_use_scoped_release_evidence() -> None:
    phase8 = PHASE8_CONTRACT.read_text(encoding="utf-8")
    architecture = ARCHITECTURE_MAP.read_text(encoding="utf-8")
    index = (ROOT / "docs" / "runtime-v3-contracts" / "README.md").read_text(
        encoding="utf-8"
    )

    assert "Remaining acceptance boundary" in phase8
    assert "still not complete" not in phase8.casefold()
    assert "verification_scope" in phase8
    assert "Dependency direction" in architecture
    assert "Approval lifecycle" in architecture
    assert "objective completion against OutcomeContract" in architecture
    assert "runtime_v3_model_runtime.py" in architecture
    assert "runtime_v3_verification.py" in architecture
    assert "runtime_v3_bundle.py" in architecture
    assert "runtime_v3_defaults.py" in architecture
    assert "services/execution/.../profiles.py" in architecture
    assert "services/execution/.../adapters.py" in architecture
    assert "agent/harness/memory.py" in architecture
    assert "mcp_tool_call.py" in architecture
    assert "Provider adaptation" in architecture
    assert "Phase 8 blocking" in architecture
    assert "21-runtime-architecture-map.md" in index

    for relative in (
        "agent/kernel/kernel.py",
        "agent/harness/context.py",
        "agent/harness/memory.py",
        "agent/runtime/event_store.py",
        "agent/providers/providers.py",
            "agent/runtime/tool_runtime.py",
        "agent/verification/viewmodel.py",
        "services/control_plane/netsec_control_plane/runtime_v3_defaults.py",
        "services/execution/netsec_execution_service/profiles.py",
        "services/execution/netsec_execution_service/adapters.py",
    ):
        assert (ROOT / relative).is_file(), relative


def test_product_blueprint_is_the_supported_overall_product_baseline() -> None:
    plan = " ".join(PLAN.read_text(encoding="utf-8-sig").split())
    blueprint = " ".join(PRODUCT_BLUEPRINT.read_text(encoding="utf-8").split())
    audit = " ".join(PRODUCT_BLUEPRINT_AUDIT.read_text(encoding="utf-8").split())
    design_index = (ROOT / "docs" / "design" / "README.md").read_text(
        encoding="utf-8"
    )
    frontend_contract = FRONTEND_VIEWMODEL_CONTRACT.read_text(encoding="utf-8")

    assert PRODUCT_BLUEPRINT.is_file()
    assert PRODUCT_BLUEPRINT_AUDIT.is_file()
    assert "docs/design/product-blueprint.md" in plan
    assert "docs/audit/product-blueprint-audit-2026-12-18.md" in plan
    assert "产品与前端总体蓝图" in plan
    assert "product-blueprint.md" in design_index
    assert "../design/product-blueprint.md" in frontend_contract

    for marker in (
        "Status: **Current design**.",
        "### 3.4 WorkSession kinds",
        "`agent_chat`",
        "`professional_task`",
        "Professional Mode never creates a project",
        "Projects do not have a Benchmark mode",
        "### 3.6 Resource layering",
        "## 6. Page blueprints (overall)",
        "## 8. Capability result collection contract",
        "UI element -> product read field -> API projection -> runtime/capability producer -> test/fixture",
        "## 11. Module breakdown and implementation sequence",
    ):
        assert marker in blueprint, marker

    assert "The overall product blueprint passes the structural design audit" in audit
    assert "The current implementation is not yet aligned" in audit
    assert "No live run was started" in audit


def test_r0_harness_design_package_is_linked_and_frozen() -> None:
    plan = " ".join(PLAN.read_text(encoding="utf-8-sig").split())
    product = " ".join(PRODUCT_BLUEPRINT.read_text(encoding="utf-8").split())
    harness = " ".join(HARNESS_BLUEPRINT.read_text(encoding="utf-8").split())
    decisions = " ".join(R0_DECISIONS.read_text(encoding="utf-8").split())
    matrix = " ".join(CAPABILITY_RESULT_MATRIX.read_text(encoding="utf-8").split())
    audit = " ".join(R0_AUDIT.read_text(encoding="utf-8").split())
    frontend = " ".join(FRONTEND_EXPERIENCE.read_text(encoding="utf-8").split())
    roadmap = " ".join(R0_ROADMAP.read_text(encoding="utf-8").split())
    design_index = (ROOT / "docs" / "design" / "README.md").read_text(
        encoding="utf-8"
    )

    for path in (
        HARNESS_BLUEPRINT,
        R0_DECISIONS,
        CAPABILITY_RESULT_MATRIX,
        R0_AUDIT,
        FRONTEND_EXPERIENCE,
        R0_ROADMAP,
    ):
        assert path.is_file(), path

    assert "docs/design/agent-harness-blueprint.md" in plan
    assert "docs/design/r0-design-decisions.md" in plan
    assert "docs/design/frontend-experience-blueprint.md" in plan
    assert "docs/design/r0-implementation-roadmap.md" in plan
    assert "docs/audit/r0-design-audit-2026-12-18.md" in plan
    assert "agent-harness-blueprint.md" in design_index
    assert "r0-design-decisions.md" in design_index
    assert "capability-result-test-matrix.md" in design_index
    assert "frontend-experience-blueprint.md" in design_index
    assert "r0-implementation-roadmap.md" in design_index
    assert "h-m1-configuration-registry-design.md" in design_index
    assert "h-m2-agent-instance-delegation-design.md" in design_index
    assert "h-m3-sustained-operation-design.md" in design_index
    assert "h-m3-base-tools-and-authorization-design.md" in design_index
    assert "h-m3-progressive-disclosure-design.md" in design_index
    assert "h-m4-context-compaction-design.md" in design_index
    assert "h-m4-memory-isolation-design.md" in design_index
    assert "h-m5-competition-headless-design.md" in design_index
    assert "h-m5-live-context-sustained-design.md" in design_index
    assert "h-m6-harness-metrics-design.md" in design_index
    assert "h-m6-r1-golden-fault-gate.md" in design_index
    for frozen_document in (product, harness, decisions, matrix, audit, frontend, roadmap):
        assert "real_world" not in frozen_document
        assert "long-running" not in frozen_document
    assert "19 个领域 Role" in harness

    assert "AgentInstance" in product
    assert "3.4.1 AgentInstantiation and Preset" in product
    for marker in (
        "Run 与 AgentInstance 的关系",
        "ExecutionPreset",
        "Level 0：常驻基础工具层",
        "四层作用域",
        "Prompt 与 Description Registry",
        "竞赛/headless 端到端路径",
    ):
        assert marker in harness, marker

    assert "状态：**当前有效设计**" in decisions
    assert "R0 设计包已冻结" in decisions
    for number in range(1, 11):
        assert f"D-{number:02d}" in decisions
    assert "TargetContext" in decisions
    assert "ContinuityMode" in decisions
    assert "live" in decisions
    assert "sustained" in decisions
    assert "Sustained Operation" in decisions
    assert "reasoning_effort" in harness
    assert "live" in harness
    assert "sustained" in harness
    assert "Preset/TargetContext/Continuity 与 Role 覆盖设计自评" in harness
    assert "frontend-experience-blueprint.md" in product

    assert "T0 Contract" in matrix
    assert "T5 Live" in matrix
    assert "Live-environment Sustained Operation" in matrix
    assert "状态：R0 整体设计与决策审计完成并已冻结" in audit
    assert "R0 设计基线已冻结" in audit
    assert "Status: **Current design**" in product
    assert "R0 已冻结" in harness

    assert "R0 — 设计冻结" in roadmap
    assert "H1.1–H6.2 均已实现并验证" in roadmap
    assert "H2.3 已由最小协调器实现" in roadmap
    assert "H3.1 已建立 resident base capability 清单" in roadmap
    assert "H3.2 已完成渐进披露" in roadmap
    assert "H4.1 已完成每个 AgentInstance 的稳定上下文与 checkpoint 压缩" in roadmap
    assert "H4.2 已完成四层 Memory 收口" in roadmap
    assert "H5.1 已完成竞赛 headless 收口" in roadmap
    assert "H5.2 已完成 live context 收口" in roadmap
    assert "H6.1 已完成 Harness 指标与回归门收口" in roadmap
    assert "H6.2 已完成 R1 golden/fault 汇总与离线门收口" in roadmap
    assert "R1 退出条件已满足并关闭" in roadmap
    assert "R1 — Harness 核心与合同实现" in roadmap
    assert "R5 — 跨领域成熟与发布基线" in roadmap
    assert "Sustained Operation" in roadmap
    assert "TargetContext" in roadmap

    for marker in (
        "AgentTree",
        "ContextInspector",
        "DecisionPanel",
        "EvaluatorTrace",
        "私有 chain-of-thought",
        "390×844",
    ):
        assert marker in frontend, marker
