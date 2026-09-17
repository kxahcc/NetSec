"""Obligations: "必须被判定的事" = 单元 × 类别（S1 骨架）。

四件套（本片）
  落点：本模块（新）+ `tests/unit/test_obligations.py`
  接口：`ObligationKey` / `obligation_id` / `ObligationRecord` / `ObligationLedger` /
        `SelectionRecord` / `obligation_ids_from_hypothesis`
  删除清单：本片不删代码。它建立的身份**取代**三套旧待办 id 空间
        （`work_order:` / `agent_work_orders` / `l3_candidate_refs`）——旧生产者由 S2 迁移，届时加守卫禁止旧拼法。
  判据：`obligation_total` / `obligation_terminal_rate` / `open_obligation_count`（结果读数，见 W0 D1 表）。
  反例（G3）：F4（覆盖读数没变成作业单）、O1b（同一件事两种 id 空间 → 52/64 通道无法裁定）、
        F84（假设不是一等对象）——本片让这三条有可复现的红→绿。

为什么需要它（评审 12 §4 的四条根因）：
  * 覆盖没有分母 → 义务是分母，且**必须有终态**；
  * 同一事实多套 id 空间 → 义务身份**只有一个**（大小写/尾斜杠/查询串位置不同不算不同事）；
  * 平台替模型决定 → 义务只记录"要判定什么"，**不记录怎么打**；
  * 假设不是一等对象 → 假设是义务的合法来源（``origin=hypothesis``），并同样必须闭环。

本模块是纯函数/纯数据结构：不做 IO、不读配置、不判漏洞。
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

STATUS_PENDING = "pending"
STATUS_ACCEPTED = "accepted"
STATUS_REFUTED = "refuted"
STATUS_INCONCLUSIVE = "inconclusive"
STATUS_NOT_ATTEMPTED = "not_attempted"

#: 只有这五种状态；四种终态 + 未开始（``pending`` 不是终态）。
OBLIGATION_STATUSES: tuple[str, ...] = (
    STATUS_PENDING,
    STATUS_ACCEPTED,
    STATUS_REFUTED,
    STATUS_INCONCLUSIVE,
    STATUS_NOT_ATTEMPTED,
)
TERMINAL_STATUSES: frozenset[str] = frozenset(
    {STATUS_ACCEPTED, STATUS_REFUTED, STATUS_INCONCLUSIVE, STATUS_NOT_ATTEMPTED}
)

MISSING_EVIDENCE_REF = "evidence_ref"
MISSING_COUNTEREXAMPLE = "counterexample"
MISSING_REASON = "reason"

#: 义务的领域：这三层/五条 lane 由 C.12/C.14 定稿；``recon`` 是测绘层。
DOMAINS: tuple[str, ...] = ("recon", "web", "host", "whitebox", "supply_chain", "identity")

#: 单元种类：前六种来自测绘/处置的观测结构，``code_unit`` 供白盒扩展。
UNIT_KINDS: tuple[str, ...] = (
    "asset",
    "service",
    "endpoint",
    "input",
    "component",
    "credential",
    "code_unit",
)

_DEFAULT_PORTS = {"http": "80", "https": "443"}


def _canonical_endpoint(value: Any) -> str:
    """URL-ish identity: scheme/host 小写、去默认端口、去尾斜杠、保留查询串顺序。

    "http://H/item/?id=1" 与 "http://h/item?id=1" 必须是同一件事——否则同一单元会在台账里
    变成两条义务（O1b 的根因：同一件事三套拼法）。
    """

    text = str(value or "").strip()
    if not text:
        return ""
    scheme = ""
    rest = text
    if "://" in text:
        scheme, rest = text.split("://", 1)
        scheme = scheme.strip().lower()
    authority, _, path_and_more = rest.partition("/")
    authority = authority.strip().lower()
    host, _, port = authority.partition(":")
    port = port.strip()
    if scheme and port == _DEFAULT_PORTS.get(scheme):
        port = ""
    authority = f"{host}:{port}" if port else host
    path, sep, remainder = path_and_more.partition("?")
    if path in {"", "/"}:
        path = ""
    else:
        path = path.rstrip("/")
    tail = f"?{remainder}" if sep and remainder else ""
    prefix = f"{scheme}://" if scheme else ""
    if not path and not tail:
        return f"{prefix}{authority}"
    return f"{prefix}{authority}/{path}{tail}"


def _token(value: Any) -> str:
    return str(value or "").strip().lower().replace(" ", "_").replace("-", "_")


@dataclass(frozen=True)
class ObligationKey:
    """一条义务的身份：领域 + 单元 + 类别。"""

    domain: str
    unit_kind: str
    unit_id: str
    claim_class: str
    method: str = ""
    location: str = ""
    name: str = ""

    @classmethod
    def build(
        cls,
        *,
        domain: str,
        unit_kind: str,
        claim_class: str,
        endpoint: str = "",
        asset: str = "",
        service: str = "",
        component: str = "",
        credential: str = "",
        code_unit: str = "",
        method: str = "",
        location: str = "",
        name: str = "",
    ) -> ObligationKey:
        kind = _token(unit_kind) or "endpoint"
        if kind not in UNIT_KINDS:
            kind = "endpoint"
        raw_unit = {
            "asset": asset or endpoint,
            "service": service or endpoint,
            "endpoint": endpoint,
            "input": endpoint,
            "component": component or endpoint,
            "credential": credential or endpoint,
            "code_unit": code_unit or endpoint,
        }[kind]
        unit_id = _canonical_endpoint(raw_unit) if "://" in str(raw_unit) else str(raw_unit or "").strip()
        return cls(
            domain=_token(domain) or "web",
            unit_kind=kind,
            unit_id=unit_id,
            claim_class=_token(claim_class),
            method=_token(method).upper(),
            location=_token(location),
            name=_token(name) if kind == "input" else "",
        )

    def as_parts(self) -> tuple[str, ...]:
        return (
            self.domain,
            self.unit_kind,
            self.unit_id,
            self.method,
            self.location,
            self.name,
            self.claim_class,
        )


def obligation_id(key: ObligationKey) -> str:
    """确定性、可读、可跨 run 复现的义务 id（方差的地基）。"""

    return "obligation:" + ":".join(key.as_parts())


@dataclass
class ObligationRecord:
    """一条义务的当前状态（终态语义见模块头）。"""

    obligation_id: str
    key: ObligationKey
    status: str = STATUS_PENDING
    evidence_refs: tuple[str, ...] = ()
    missing: tuple[str, ...] = ()
    reason: str = ""
    counterexample: Mapping[str, Any] | None = None
    origin: str = "enumeration"
    created_from: str = ""
    hypothesis_id: str = ""
    selection_id: str = ""
    decided_by: str = ""
    history: tuple[Mapping[str, Any], ...] = field(default_factory=tuple)

    @property
    def terminal(self) -> bool:
        return self.status in TERMINAL_STATUSES

    def to_payload(self) -> dict[str, Any]:
        return {
            "obligation_id": self.obligation_id,
            "domain": self.key.domain,
            "unit_kind": self.key.unit_kind,
            "unit_id": self.key.unit_id,
            "method": self.key.method,
            "location": self.key.location,
            "name": self.key.name,
            "class": self.key.claim_class,
            "status": self.status,
            "evidence_refs": list(self.evidence_refs),
            "missing": list(self.missing),
            "reason": self.reason,
            "origin": self.origin,
            "created_from": self.created_from,
            "hypothesis_id": self.hypothesis_id,
            "selection_id": self.selection_id,
            "decided_by": self.decided_by,
        }


def _strings(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        value = [value]
    return tuple(str(item).strip() for item in (value or ()) if str(item).strip())


def _record_from_item(item: Mapping[str, Any]) -> ObligationRecord:
    """把模型/平台写的一条义务写成记录，并**在写入时强制终态语义**。

    * ``accepted`` 没有证据引用 → 降级为 ``inconclusive``（F70/F91 的老纪律：没有证据就不是确认）；
    * ``refuted`` 没有可复现反例 → 降级为 ``inconclusive``（评审 01 决策 4：未复现 ≠ 证伪）；
    * ``inconclusive`` / ``not_attempted`` 没有理由 → 记 ``missing=[reason]``。
    """

    key_value = item.get("key")
    if isinstance(key_value, ObligationKey):
        key = key_value
    else:
        raise TypeError("obligation item must carry an ObligationKey under 'key'")

    status = _token(item.get("status") or STATUS_PENDING)
    if status not in OBLIGATION_STATUSES:
        status = STATUS_PENDING
    evidence_refs = _strings(item.get("evidence_refs") or item.get("evidence"))
    missing = list(_strings(item.get("missing")))
    reason = str(item.get("reason") or "").strip()
    counterexample = item.get("counterexample")
    counterexample = dict(counterexample) if isinstance(counterexample, Mapping) and counterexample else None

    if status == STATUS_ACCEPTED and not evidence_refs:
        status = STATUS_INCONCLUSIVE
        missing.append(MISSING_EVIDENCE_REF)
    if status == STATUS_REFUTED and counterexample is None:
        status = STATUS_INCONCLUSIVE
        missing.append(MISSING_COUNTEREXAMPLE)
    if status in {STATUS_INCONCLUSIVE, STATUS_NOT_ATTEMPTED} and not reason:
        missing.append(MISSING_REASON)

    return ObligationRecord(
        obligation_id=obligation_id(key),
        key=key,
        status=status,
        evidence_refs=evidence_refs,
        missing=tuple(dict.fromkeys(missing)),
        reason=reason,
        counterexample=counterexample,
        origin=str(item.get("origin") or "enumeration").strip() or "enumeration",
        created_from=str(item.get("created_from") or "").strip(),
        hypothesis_id=str(item.get("hypothesis_id") or "").strip(),
        selection_id=str(item.get("selection_id") or "").strip(),
        decided_by=str(item.get("decided_by") or "").strip(),
    )


def _merge(previous: ObligationRecord, incoming: ObligationRecord) -> ObligationRecord:
    """Later facts refine; a terminal state is never undone by a later ``pending``."""

    if previous.terminal and not incoming.terminal:
        return previous
    history = (*previous.history, previous.to_payload())
    merged = incoming
    merged.history = history
    merged.evidence_refs = tuple(
        dict.fromkeys((*previous.evidence_refs, *incoming.evidence_refs))
    )
    merged.missing = tuple(
        dict.fromkeys((*previous.missing, *incoming.missing))
    ) if incoming.terminal else incoming.missing
    merged.hypothesis_id = incoming.hypothesis_id or previous.hypothesis_id
    merged.selection_id = incoming.selection_id or previous.selection_id
    merged.created_from = incoming.created_from or previous.created_from
    merged.reason = incoming.reason or previous.reason
    merged.counterexample = incoming.counterexample or previous.counterexample
    return merged


@dataclass
class ObligationLedger:
    """义务台账：唯一身份、可计数分母、必须闭环。"""

    records: dict[str, ObligationRecord] = field(default_factory=dict)

    @classmethod
    def from_items(cls, items: Iterable[Mapping[str, Any]]) -> ObligationLedger:
        ledger = cls()
        for item in items or ():
            if not isinstance(item, Mapping):
                continue
            incoming = _record_from_item(item)
            previous = ledger.records.get(incoming.obligation_id)
            ledger.records[incoming.obligation_id] = (
                _merge(previous, incoming) if previous is not None else incoming
            )
        return ledger

    @property
    def total(self) -> int:
        return len(self.records)

    def record_for(self, key: ObligationKey) -> ObligationRecord | None:
        return self.records.get(obligation_id(key))

    def open_records(self) -> tuple[ObligationRecord, ...]:
        return tuple(record for record in self.records.values() if not record.terminal)

    def gaps(self) -> tuple[dict[str, Any], ...]:
        """未终态 + 带 missing 的终态：报告里"还差什么"的来源。"""

        rows: list[dict[str, Any]] = []
        for record in self.records.values():
            if record.terminal and not record.missing:
                continue
            rows.append(
                {
                    "obligation_id": record.obligation_id,
                    "status": record.status,
                    "domain": record.key.domain,
                    "class": record.key.claim_class,
                    "unit": record.key.unit_id,
                    "missing": list(record.missing),
                    "reason": record.reason,
                }
            )
        return tuple(rows)

    def summarize(self) -> dict[str, Any]:
        by_domain: dict[str, int] = {}
        by_class: dict[str, int] = {}
        terminal_by_status: dict[str, int] = {}
        by_origin: dict[str, int] = {}
        terminal = 0
        for record in self.records.values():
            by_domain[record.key.domain] = by_domain.get(record.key.domain, 0) + 1
            by_class[record.key.claim_class] = by_class.get(record.key.claim_class, 0) + 1
            by_origin[record.origin] = by_origin.get(record.origin, 0) + 1
            if record.terminal:
                terminal += 1
                terminal_by_status[record.status] = terminal_by_status.get(record.status, 0) + 1
        total = self.total
        return {
            "schema_version": "netsec.obligations/1",
            "obligation_total": total,
            "open_obligation_count": total - terminal,
            "obligation_terminal_rate": round(terminal / total, 4) if total else 1.0,
            "terminal_by_status": terminal_by_status,
            "by_domain": by_domain,
            "by_class": by_class,
            "by_origin": by_origin,
            "gap_count": len(self.gaps()),
        }


@dataclass(frozen=True)
class SelectionRecord:
    """选择层的一次决定（C47）：载荷是**目标集合**，同一批目标不得重复决定。"""

    selection_id: str
    targets: tuple[str, ...]
    lanes: tuple[str, ...]
    reason: str
    source: str = "auto"
    operator_id: str = ""
    supersedes: str = ""

    @classmethod
    def build(
        cls,
        *,
        targets: Sequence[str],
        lanes: Sequence[str],
        reason: str,
        source: str = "auto",
        operator_id: str = "",
        supersedes: str = "",
    ) -> SelectionRecord:
        normalized_targets = tuple(sorted({str(item).strip() for item in targets or () if str(item).strip()}))
        normalized_lanes = tuple(sorted({_token(item) for item in lanes or () if _token(item)}))
        digest = hashlib.sha1(
            ("|".join(normalized_targets) + "#" + "|".join(normalized_lanes)).encode("utf-8")
        ).hexdigest()[:16]
        return cls(
            selection_id=f"selection:{digest}",
            targets=normalized_targets,
            lanes=normalized_lanes,
            reason=str(reason or "").strip(),
            source=_token(source) or "auto",
            operator_id=str(operator_id or "").strip(),
            supersedes=str(supersedes or "").strip(),
        )

    def is_duplicate_of(self, other: SelectionRecord) -> bool:
        """同一批目标 + 同一组 lane 且互不 supersede ⇒ 重复决定（O14 的守卫判据）。"""

        if not isinstance(other, SelectionRecord):
            return False
        if self.supersedes or other.supersedes:
            return False
        return self.targets == other.targets and self.lanes == other.lanes

    def to_payload(self) -> dict[str, Any]:
        return {
            "selection_id": self.selection_id,
            "targets": list(self.targets),
            "lanes": list(self.lanes),
            "reason": self.reason,
            "source": self.source,
            "operator_id": self.operator_id,
            "supersedes": self.supersedes,
        }


def obligation_ids_from_hypothesis(hypothesis: Mapping[str, Any]) -> dict[str, ObligationKey]:
    """假设 → 义务（C48）：假设是义务的合法来源，``origin=hypothesis``。

    一个假设可以点名多个类别（``classes``）；每个 (单元 × 类别) 生成一条义务。
    """

    target = str(
        hypothesis.get("target") or hypothesis.get("url") or hypothesis.get("endpoint") or ""
    ).strip()
    if not target:
        return {}
    classes = _strings(hypothesis.get("classes") or hypothesis.get("class") or hypothesis.get("vulnerability_class"))
    if not classes:
        return {}
    is_url = "://" in target
    keys: dict[str, ObligationKey] = {}
    for claim_class in classes:
        key = ObligationKey.build(
            domain=str(hypothesis.get("domain") or ("web" if is_url else "host")),
            unit_kind=str(hypothesis.get("unit_kind") or ("endpoint" if is_url else "service")),
            claim_class=claim_class,
            endpoint=target,
        )
        keys[obligation_id(key)] = key
    return keys
