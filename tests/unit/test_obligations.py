"""S1：义务身份与义务台账（C1 / C47 / C48）。

四件套（本片）
  落点：`services/control_plane/netsec_control_plane/obligations.py`（新）+ 本文件
  接口：`ObligationKey` / `obligation_id` / `ObligationRecord` / `ObligationLedger` /
        `SelectionRecord` / `obligation_ids_from_hypothesis`
  删除清单：本片不删代码；它取代的是"三套待办 id 空间"（`work_order:` / `agent_work_orders` /
        `l3_candidate_refs`）——旧生产者会在 S2 迁到义务身份，届时由守卫禁止旧拼法。
  判据：`obligation_total` / `obligation_terminal_rate` / `open_obligation_count`（结果读数）。
  反例（G3）：F4（覆盖读数没变成作业单）+ O1b（同一件事两种 id 空间 → 52/64 通道无法裁定）
        + F84（假设不是一等对象）——本片让这三条有可复现的红→绿。
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.obligations import (  # noqa: E402
    STATUS_ACCEPTED,
    STATUS_INCONCLUSIVE,
    STATUS_NOT_ATTEMPTED,
    STATUS_PENDING,
    STATUS_REFUTED,
    ObligationKey,
    ObligationLedger,
    SelectionRecord,
    obligation_id,
    obligations_from_hypotheses,
)


def _key(class_name: str = "sqli", name: str = "id", endpoint: str = "http://h/item?id=1"):
    return ObligationKey.build(
        domain="web",
        unit_kind="input",
        endpoint=endpoint,
        method="get",
        location="query",
        name=name,
        claim_class=class_name,
    )


def test_the_same_unit_and_class_has_one_identity_whatever_it_is_spelled_like() -> None:
    """反例 O1b：同一件事被三种拼法表达 → 必须收敛成一条义务。

    r11 的实测是 64 条通道里 52 条没有对应 claim；r10 是 41/41。根因不是"少了记录"，
    而是同一件事在 `work_order:` / `agent_work_orders` / `l3_candidate_refs` 三套 id 空间里各写一遍。
    """

    a = _key(endpoint="http://H/item/?id=1", name="ID")
    b = _key(endpoint="http://h/item?id=1", name="id")
    assert a == b, "大小写/尾斜杠/查询串位置不同，身份必须相同"

    ledger = ObligationLedger.from_items(
        [
            {"key": a, "origin": "enumeration", "created_from": "obs_1"},
            {"key": b, "origin": "work_order", "created_from": "wo-1"},
        ]
    )
    assert ledger.total == 1, "同一 (单元 × 类别) 只能有一条义务"


def test_terminal_states_are_the_only_four_and_each_has_a_meaning() -> None:
    ledger = ObligationLedger.from_items(
        [
            {"key": _key(), "origin": "enumeration"},
            {
                "key": _key("xss"),
                "origin": "enumeration",
                "status": STATUS_REFUTED,
                "reason": "去掉载荷后响应逐字节相同",
                "counterexample": {"baseline": "ev_1", "payload": "ev_2"},
                "evidence_refs": ["ev_1", "ev_2"],
            },
            {
                "key": _key("command_injection"),
                "origin": "enumeration",
                "status": STATUS_INCONCLUSIVE,
                "reason": "被 WAF 拦截，未取得回读",
                "missing": ["readback"],
            },
            {
                "key": _key("path_traversal"),
                "origin": "enumeration",
                "status": STATUS_NOT_ATTEMPTED,
                "reason": "预算耗尽",
            },
            {
                "key": _key("open_redirect"),
                "origin": "enumeration",
                "status": STATUS_ACCEPTED,
                "evidence_refs": ["ev_3"],
            },
        ]
    )
    states = {record.status for record in ledger.records.values()}
    assert states <= {
        STATUS_PENDING,
        STATUS_ACCEPTED,
        STATUS_REFUTED,
        STATUS_INCONCLUSIVE,
        STATUS_NOT_ATTEMPTED,
    }
    # 规则：refuted 必须有可复现反例；inconclusive / not_attempted 必须有理由
    grounded = ledger.record_for(_key("xss"))
    assert grounded is not None and grounded.counterexample, "refuted 必须带可复现反例"
    assert grounded.reason, "refuted 必须说明反例是什么"
    inc = ledger.record_for(_key("command_injection"))
    assert inc is not None and inc.reason and inc.missing, "inconclusive 必须带理由与 missing"
    na = ledger.record_for(_key("path_traversal"))
    assert na is not None and na.reason, "not_attempted 必须带原因"


def test_terminal_rate_counts_terminal_states_only() -> None:
    ledger = ObligationLedger.from_items(
        [
            {"key": _key(), "origin": "enumeration"},
            {
                "key": _key("xss"),
                "origin": "enumeration",
                "status": STATUS_ACCEPTED,
                "evidence_refs": ["ev_1"],
            },
            {
                "key": _key("csrf"),
                "origin": "enumeration",
                "status": STATUS_NOT_ATTEMPTED,
                "reason": "授权范围外",
            },
        ]
    )
    summary = ledger.summarize()
    assert summary["obligation_total"] == 3
    assert summary["open_obligation_count"] == 1
    assert summary["obligation_terminal_rate"] == round(2 / 3, 4)
    assert summary["by_domain"] == {"web": 3}
    assert summary["terminal_by_status"][STATUS_ACCEPTED] == 1


def test_a_selection_record_carries_a_set_of_targets_and_flags_duplicates() -> None:
    """C47：selection 的载荷是**目标集合**；对同一批目标的重复决定是缺陷（O14）。"""

    first = SelectionRecord.build(
        targets=["asset:site", "endpoint:/login.php", "endpoint:/vulnerabilities/sqli/"],
        lanes=["web"],
        reason="测绘显示这是单站点 web 应用",
        source="auto",
    )
    same_again = SelectionRecord.build(
        targets=["endpoint:/login.php", "asset:site", "endpoint:/vulnerabilities/sqli/"],
        lanes=["web"],
        reason="fallback selection",
        source="auto",
    )
    assert first.targets == same_again.targets, "集合语义：顺序不同不算不同决定"
    assert first.is_duplicate_of(same_again) is True, "同一批目标重复决定必须被检出（O14）"

    later = SelectionRecord.build(
        targets=["asset:site", "endpoint:/upload.php"],
        lanes=["web"],
        reason="处置阶段回填了新端点",
        source="auto",
        supersedes=first.selection_id,
    )
    assert first.is_duplicate_of(later) is False, "回填后追加目标属于新增决定，不是重复"


def test_a_hypothesis_becomes_an_obligation_and_must_reach_a_terminal_state() -> None:
    """C48：假设是义务的合法来源（origin=hypothesis），且该义务必须闭环。

    Read through the adapter the run actually uses: ``obligations_from_hypotheses`` is
    what ``obligation_ledger_from_events`` calls.  The first version of this test drove a
    second, unwired "hypothesis payload -> keys" helper, so it kept a dangling
    implementation alive and proved nothing about the live path.
    """

    class _Hypothesis:
        def __init__(self, **kw) -> None:
            self.__dict__.update(kw)

    class _HypothesisLedger:
        def __init__(self, records) -> None:  # noqa: ANN001
            self.records = records

    ledger = obligations_from_hypotheses(
        _HypothesisLedger(
            {
                "hyp-1": _Hypothesis(
                    hypothesis_id="hyp-1",
                    claim="low-privilege user may reach the admin page",
                    target_binding="http://h/security.php",
                    claim_class="access_control",
                    status="proposed",
                    reason="",
                )
            }
        )
    )

    record = next(iter(ledger.records.values()))
    assert record.origin == "hypothesis" and record.hypothesis_id == "hyp-1"
    assert record.key.domain == "web" and record.key.claim_class == "access_control"
    assert record.status == STATUS_PENDING, "假设派生的义务同样必须有终态"
    # Pending means open: the run may not close while this obligation has no ground.
    assert record in ledger.open_records()


def test_the_obligation_ledger_reads_the_existing_verdicts_instead_of_a_second_store() -> None:
    """接线：义务的状态来自**已有的判定台账**，不是第二份判决存储。

    这条是"孤岛条款"的反面：如果义务台账自己存状态，就会变成第二套事实源。
    它也把同一件事的两种写法（`candidate:` / `finding:` 前缀）收敛到同一条义务。
    """

    from netsec_control_plane.obligations import obligations_from_judgements

    class _Record:
        def __init__(self, **kw):
            self.__dict__.update(kw)

    class _Ledger:
        def __init__(self, records):
            self.records = records

    verdicts = _Ledger(
        {
            "candidate:sqli-1": _Record(
                claim_id="candidate:sqli-1",
                claim_kind="finding",
                claim_class="sqli",
                target="http://h/item?id=1",
                status="accepted",
                evidence_refs=("ev_tool_9",),
                missing=(),
                reason="row read back from the parameter",
                node_id="host_evidence_judge",
            ),
            "finding:sqli-1": _Record(
                claim_id="finding:sqli-1",
                claim_kind="finding",
                claim_class="sqli",
                target="http://h/item?id=1",
                status="accepted",
                evidence_refs=("ev_tool_9",),
                missing=(),
                reason="row read back from the parameter",
                node_id="host_evidence_judge",
            ),
            "obs:1": _Record(
                claim_id="obs:1",
                claim_kind="observation",
                claim_class="technology",
                target="http://h/",
                status="accepted",
                evidence_refs=("ev_tool_1",),
                missing=(),
                reason="fingerprint",
                node_id="host_evidence_judge",
            ),
        }
    )

    ledger = obligations_from_judgements(verdicts)
    assert ledger.total == 1, "两种写法同一条义务；观察类不生成处置义务"
    record = next(iter(ledger.records.values()))
    assert record.status == STATUS_ACCEPTED
    assert record.evidence_refs == ("ev_tool_9",)
    assert record.origin == "judgement"
    assert record.decided_by == "host_evidence_judge"


def test_selections_are_read_from_recorded_events_and_duplicates_are_flagged() -> None:
    """selection 的读写通道：读既有 `targets.selected` 事件，并检出重复决定。"""

    from netsec_control_plane.obligations import selections_from_events

    class _Event:
        def __init__(self, event_type, payload):
            self.event_type = event_type
            self.payload = payload

    events = (
        _Event("targets.selected", {"asset_ids": ["site", "login"], "reason": "mapping says single site", "source": "auto"}),
        _Event("targets.selected", {"asset_ids": ["login", "site"], "reason": "fallback selection", "source": "auto"}),
        _Event("targets.selected", {"asset_ids": ["site", "upload"], "reason": "new endpoint found", "supersedes": "selection:x"}),
        _Event("assets.approved", {"asset_ids": ["site"]}),
    )
    readings = selections_from_events(events)

    assert readings["selection_count"] == 3, "只读选择事件，别的类型不掺进来"
    assert readings["duplicate_count"] == 1, "同一批目标的第二次决定必须被点名"
    assert readings["duplicates"][0]["targets"] == ["login", "site"], "集合语义：顺序不同仍是同一批"
    assert readings["selections"][1]["reason"] == "fallback selection"


def test_a_hypothesis_opens_an_obligation_and_never_closes_it() -> None:
    """假设台账 → 义务：**任何**假设状态都只开一条待办，绝不定终态。

    这条契约改过一次。原来把假设自己的 `confirmed`/`refuted` 提升成 `accepted`/
    `refuted`，而假设记录通常没有证据，于是它在写入时就被降级成
    `inconclusive + missing=[evidence_ref]` —— 一个终态记录。合并顺序又把假设排在
    判定之后，且两个都是终态时"后到的赢"，所以**判官带证据的 accepted 被假设的缺口
    盖掉**（实测 `eng_accept_20260919_dvwa_full_r23`：一条带 UNION 读库回显的 SQLi
    在面板、报告、验收包里全部显示"从未确认"）。

    判官才是下结论的那一层；假设只是"模型提出过这件事"。
    """

    class _Hypothesis:
        def __init__(self, **kw):
            self.__dict__.update(kw)

    class _HypothesisLedger:
        def __init__(self, records):
            self.records = records

    ledger = _HypothesisLedger(
        {
            "hyp-1": _Hypothesis(
                hypothesis_id="hyp-1",
                claim="low-privilege user may reach the admin page",
                target_binding="http://h/security.php",
                claim_class="access_control",
                status="proposed",
                reason="",
            ),
            "hyp-2": _Hypothesis(
                hypothesis_id="hyp-2",
                claim="id parameter is injectable",
                target_binding="http://h/item?id=1",
                claim_class="sqli",
                status="confirmed",
                evidence_refs=("ev_tool_3",),
                reason="judgement accepted",
            ),
            "hyp-3": _Hypothesis(
                hypothesis_id="hyp-3",
                claim="maybe upload filter bypass",
                target_binding="http://h/upload.php",
                claim_class="file_upload",
                status="refuted",
                reason="tried three extensions, all rejected",
            ),
        }
    )
    obligations = obligations_from_hypotheses(ledger)

    assert obligations.total == 3
    proposed = next(
        record for record in obligations.records.values() if record.hypothesis_id == "hyp-1"
    )
    assert proposed.status == STATUS_PENDING and proposed.origin == "hypothesis"

    for hypothesis_id in ("hyp-2", "hyp-3"):
        record = next(
            item for item in obligations.records.values() if item.hypothesis_id == hypothesis_id
        )
        assert record.status == STATUS_PENDING, hypothesis_id
        assert not record.terminal, hypothesis_id
        # What the hypothesis knew still travels -- it simply does not conclude.
        if hypothesis_id == "hyp-2":
            assert record.evidence_refs == ("ev_tool_3",)


def test_a_proposal_cannot_overwrite_a_judged_acceptance() -> None:
    """The r23 headline: the judge confirmed SQL injection, and a hypothesis hid it.

    The obligation board, the report and the acceptance pack all read the merged record,
    so this one merge decides what every surface says about a confirmed finding.
    """

    from netsec_control_plane.obligation_runtime import merge_ledgers  # noqa: PLC0415
    from netsec_control_plane.obligations import (  # noqa: PLC0415 - local to this test
        MISSING_EVIDENCE_REF,
        ObligationLedger,
    )

    key = ObligationKey.build(
        domain="web", unit_kind="endpoint", claim_class="sqli", endpoint="http://h/x"
    )
    judged = ObligationLedger.from_items(
        [
            {
                "key": key,
                "origin": "judgement",
                "status": STATUS_ACCEPTED,
                "evidence_refs": ["ev_tool_union_readback"],
                "reason": "the UNION payload read rows back out of the database",
            }
        ]
    )
    proposed = ObligationLedger.from_items(
        [
            {
                "key": key,
                "origin": "hypothesis",
                "hypothesis_id": "hyp-1",
                "status": STATUS_INCONCLUSIVE,
                "missing": [MISSING_EVIDENCE_REF],
            }
        ]
    )

    # The real merge order: judgements before hypotheses (obligation_runtime).
    merged = merge_ledgers(judged, proposed).records[obligation_id(key)]

    assert merged.status == STATUS_ACCEPTED
    assert merged.origin == "judgement"
    assert merged.evidence_refs == ("ev_tool_union_readback",)
    # The proposal's own gap is not written onto the judge's conclusion.
    assert MISSING_EVIDENCE_REF not in merged.missing
    assert merged.hypothesis_id == "hyp-1"


def test_the_same_obligation_has_the_same_id_across_runs() -> None:
    """方差的地基：同一目标两次 run 里，同一 (单元 × 类别) 必须得到同一个 id。"""

    import uuid

    def _run() -> str:
        key = _key(endpoint=f"http://h/item?id={uuid.uuid4().hex}")
        ledger = ObligationLedger.from_items([{"key": key, "origin": "enumeration"}])
        return next(iter(ledger.records))

    from netsec_control_plane.obligations import obligation_id

    key = _key()
    assert obligation_id(key) == obligation_id(_key())
    assert obligation_id(key) == obligation_id(_key())
    # The unit is the endpoint; the parameter travels in the key, not in the URL.  Two
    # runs hitting the same endpoint with different *values* are the same obligation
    # (this used to assert the opposite, which is what kept a judge's verdict about
    # ``/sqli?id=1`` from ever closing the hypothesis about ``/sqli``).
    assert _run() == _run()
    # A different parameter is a different unit: the name is what distinguishes them.
    from netsec_control_plane.obligations import ObligationKey

    assert obligation_id(
        ObligationKey.build(
            domain="web", unit_kind="input", endpoint="http://h/item", name="id", claim_class="sqli"
        )
    ) != obligation_id(
        ObligationKey.build(
            domain="web",
            unit_kind="input",
            endpoint="http://h/item",
            name="name",
            claim_class="sqli",
        )
    )


def test_an_accepted_mapping_fact_is_not_counted_as_a_class_conclusion() -> None:
    """The console's "已确认 75" was 71 mapping facts and 4 class conclusions.

    Measured on the first full acceptance run: the header printed one accepted count over a
    ledger whose accepted obligations were almost all ``endpoint_exists`` / ``input_exists``
    -- "this address exists" -- and an operator reads that number as "75 vulnerabilities".
    The two populations are counted apart.
    """

    ledger = ObligationLedger.from_items(
        [
            {
                "key": _key("endpoint_exists", name="", endpoint="http://h/a"),
                "origin": "enumeration",
                "status": STATUS_ACCEPTED,
                "evidence_refs": ["ev_1"],
            },
            {
                "key": _key("input_exists", name="id"),
                "origin": "enumeration",
                "status": STATUS_ACCEPTED,
                "evidence_refs": ["ev_2"],
            },
            {
                "key": _key("sqli"),
                "origin": "judgement",
                "status": STATUS_ACCEPTED,
                "evidence_refs": ["ev_3"],
            },
        ]
    )

    summary = ledger.summarize()

    assert summary["accepted_surface_fact_count"] == 2
    assert summary["accepted_class_conclusion_count"] == 1
    assert summary["accepted_class_conclusion_by_class"] == {"sqli": 1}
    assert summary["accepted_surface_fact_by_class"] == {"endpoint_exists": 1, "input_exists": 1}
